// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package postgres

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"go.uber.org/zap"
	"golang.org/x/sync/singleflight"
	"google.golang.org/api/option"
	"google.golang.org/api/sqladmin/v1"

	lru "github.com/hashicorp/golang-lru/v2"

	backendtls "gateway/internal/backend/tls"
	"gateway/internal/token"
	"gateway/internal/util/useragent"
)

const (
	maxCachedCABundles = 1024
	caFetchTimeout     = 5 * time.Second
)

var (
	errInvalidCA     = errors.New("invalid CA")
	errCANotModified = errors.New("CA bundle not modified")
)

// caBundle is the set of CA certificates a source serves for a database.
type caBundle struct {
	certs   []*x509.Certificate
	version string
	// dnsNames are the names the source lists for the database server, if it lists any.
	dnsNames []string
}

type caProvider interface {
	// cacheKey returns the key the CA bundle for auth is cached under. Auths with the same key
	// share one bundle.
	cacheKey(auth token.Auth) string
	// fetch returns the CA bundle the source currently serves. errCANotModified when the source
	// answers that it still serves version.
	fetch(ctx context.Context, auth token.Auth, version string) (*caBundle, error)
	// refreshInterval returns how often a cached CA bundle is fetched again.
	refreshInterval() time.Duration
	// tlsConfig returns the TLS config that verifies the database server against bundle, whose
	// certificates rootCAs holds.
	tlsConfig(auth token.Auth, bundle *caBundle, rootCAs *x509.CertPool) *tls.Config
}

type caCacheEntry struct {
	bundle *caBundle
	// pool is the Gateway's CA pool with the bundle's certificates added.
	pool          *x509.CertPool
	cancelRefresh context.CancelFunc
}

// caManager caches the CA bundles fetched from the providers, one per cache key.
// Each cached bundle is refreshed by its own loop, at its provider's refresh interval.
type caManager struct {
	providers map[token.AuthType]caProvider
	caPool    *x509.CertPool
	logger    *zap.Logger
	cache     *lru.Cache[string, *caCacheEntry]
	refreshes singleflight.Group
	// stopped is closed when the Gateway stops, which ends every refresh loop.
	stopped <-chan struct{}
}

func newCAManager(caPool *x509.CertPool, logger *zap.Logger) (*caManager, error) {
	cache, err := lru.NewWithEvict(maxCachedCABundles, func(_ string, entry *caCacheEntry) { entry.cancelRefresh() })
	if err != nil {
		return nil, fmt.Errorf("failed to create the CA bundle cache: %w", err)
	}

	return &caManager{
		providers: map[token.AuthType]caProvider{
			token.AuthTypeAWSIAM: newAWSCAProvider(),
			token.AuthTypeGCPIAM: newCloudSQLCAProvider(),
		},
		caPool: caPool,
		logger: logger,
		cache:  cache,
	}, nil
}

func (m *caManager) start(ctx context.Context) {
	m.stopped = ctx.Done()
}

// tlsConfig returns the TLS config that verifies the database server of auth. An auth type with a
// CA provider verifies the server against the database's CA bundle; any other auth type follows
// tlsMode with the Gateway's CA pool.
func (m *caManager) tlsConfig(ctx context.Context, auth token.Auth, tlsMode token.TLSClientMode) *tls.Config {
	provider, ok := m.providers[auth.Type]
	if !ok {
		return backendtls.NewUpstreamTLSConfig(tlsMode, m.caPool)
	}

	entry := m.get(ctx, provider, auth)

	return provider.tlsConfig(auth, entry.bundle, entry.pool)
}

// get returns the cache entry of the database's CA bundle. It fetches the bundle when none is
// cached, and returns an empty bundle with the Gateway's CA pool when the fetch fails.
func (m *caManager) get(ctx context.Context, provider caProvider, auth token.Auth) *caCacheEntry {
	key := provider.cacheKey(auth)

	if cached, ok := m.cache.Get(key); ok {
		return cached
	}

	// Lookups of the same key share a refresh.
	_, _, _ = m.refreshes.Do(key, func() (any, error) {
		return nil, m.refresh(ctx, provider, auth, key)
	})

	if entry, ok := m.cache.Get(key); ok {
		return entry
	}

	return &caCacheEntry{bundle: &caBundle{}, pool: m.caPool}
}

func (m *caManager) refresh(ctx context.Context, provider caProvider, auth token.Auth, key string) error {
	cached, ok := m.cache.Peek(key)

	var cachedVersion string
	if ok {
		cachedVersion = cached.bundle.version
	}

	fetchCtx, cancel := context.WithTimeout(ctx, caFetchTimeout)
	defer cancel()

	bundle, err := provider.fetch(fetchCtx, auth, cachedVersion)
	if errors.Is(err, errCANotModified) {
		return nil
	}

	if err != nil {
		m.logger.Warn("Failed to fetch the upstream CA bundle", zap.String("ca_bundle", key), zap.Error(err))

		return err
	}

	m.logger.Info("Fetched the upstream CA bundle", zap.String("ca_bundle", key), zap.String("version", bundle.version))

	pool := m.caPool.Clone()
	for _, cert := range bundle.certs {
		pool.AddCert(cert)
	}

	if ok {
		cached.cancelRefresh()
	}

	// The loop outlives the lookup that fetched the bundle, until the bundle is replaced or evicted.
	refreshCtx, cancelRefresh := context.WithCancel(context.WithoutCancel(ctx))
	go m.refreshLoop(refreshCtx, provider, auth, key)

	m.cache.Add(key, &caCacheEntry{bundle: bundle, pool: pool, cancelRefresh: cancelRefresh})

	return nil
}

// refreshLoop refreshes the CA bundle cached under key at the provider's refresh interval, until
// ctx is canceled or the Gateway stops.
func (m *caManager) refreshLoop(ctx context.Context, provider caProvider, auth token.Auth, key string) {
	ticker := time.NewTicker(provider.refreshInterval())
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-m.stopped:
			return
		case <-ticker.C:
			_, _, _ = m.refreshes.Do(key, func() (any, error) {
				return nil, m.refresh(ctx, provider, auth, key)
			})
		}
	}
}

func parseCACertificates(bundle []byte) ([]*x509.Certificate, error) {
	var (
		certs []*x509.Certificate
		valid bool
	)

	now := time.Now()

	for block, rest := pem.Decode(bundle); block != nil; block, rest = pem.Decode(rest) {
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errInvalidCA, err)
		}

		if !cert.IsCA {
			return nil, fmt.Errorf("%w: %q is not a CA certificate", errInvalidCA, cert.Subject.CommonName)
		}

		certs = append(certs, cert)
		valid = valid || (now.After(cert.NotBefore) && now.Before(cert.NotAfter))
	}

	if !valid {
		return nil, fmt.Errorf("%w: no certificate inside its validity period", errInvalidCA)
	}

	return certs, nil
}

const (
	awsCAHost         = "truststore.pki.rds.amazonaws.com"
	awsGovCloudCAHost = "truststore.pki.us-gov-west-1.rds.amazonaws.com"
	awsChinaCAHost    = "rds-truststore.s3.cn-north-1.amazonaws.com.cn"

	awsCARefreshInterval = 24 * time.Hour
)

var errUnexpectedHTTPStatus = errors.New("unexpected HTTP status")

type awsCAProvider struct {
	client *http.Client
}

func newAWSCAProvider() *awsCAProvider {
	return &awsCAProvider{client: &http.Client{Transport: useragent.Transport{}}}
}

func (*awsCAProvider) cacheKey(auth token.Auth) string {
	return fmt.Sprintf("%s/%s", auth.Type, auth.AWSIAM.Region)
}

func (*awsCAProvider) refreshInterval() time.Duration {
	return awsCARefreshInterval
}

func (p *awsCAProvider) fetch(ctx context.Context, auth token.Auth, version string) (*caBundle, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, awsCABundleURL(auth.AWSIAM.Region), nil)
	if err != nil {
		return nil, err
	}

	if version != "" {
		req.Header.Set("If-None-Match", version)
	}

	resp, err := p.client.Do(req)
	if err != nil {
		return nil, err
	}

	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode == http.StatusNotModified {
		return nil, errCANotModified
	}

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: %s", errUnexpectedHTTPStatus, resp.Status)
	}

	bundle, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}

	certs, err := parseCACertificates(bundle)
	if err != nil {
		return nil, err
	}

	return &caBundle{certs: certs, version: resp.Header.Get("ETag")}, nil
}

func (*awsCAProvider) tlsConfig(_ token.Auth, _ *caBundle, rootCAs *x509.CertPool) *tls.Config {
	return backendtls.NewUpstreamTLSConfig(token.TLSClientModeVerifyFull, rootCAs)
}

func awsCABundleURL(region string) string {
	var host string

	switch {
	case strings.HasPrefix(region, "us-gov-"):
		host = awsGovCloudCAHost
	case strings.HasPrefix(region, "cn-"):
		host = awsChinaCAHost
	default:
		host = awsCAHost
	}

	return fmt.Sprintf("https://%s/%s/%s-bundle.pem", host, region, region)
}

const cloudSQLCARefreshInterval = time.Hour

var errCloudSQLNameMismatch = errors.New("certificate does not belong to the Cloud SQL instance")

type cloudSQLCAProvider struct {
	options []option.ClientOption

	mu      sync.Mutex
	service *sqladmin.Service
}

func newCloudSQLCAProvider() *cloudSQLCAProvider {
	return &cloudSQLCAProvider{
		options: []option.ClientOption{
			option.WithScopes(sqladmin.SqlserviceAdminScope),
			option.WithUserAgent(useragent.String()),
		},
	}
}

func (*cloudSQLCAProvider) cacheKey(auth token.Auth) string {
	return fmt.Sprintf("%s/%s", auth.Type, cloudSQLCommonName(auth.GCPIAM))
}

func (*cloudSQLCAProvider) refreshInterval() time.Duration {
	return cloudSQLCARefreshInterval
}

func (p *cloudSQLCAProvider) fetch(ctx context.Context, auth token.Auth, _ string) (*caBundle, error) {
	service, err := p.adminService(ctx)
	if err != nil {
		return nil, err
	}

	instance, err := service.Instances.Get(auth.GCPIAM.ProjectID, auth.GCPIAM.InstanceID).
		Fields("serverCaCert(cert,sha1Fingerprint)", "dnsNames/name").
		Context(ctx).
		Do()
	if err != nil {
		return nil, err
	}

	if instance.ServerCaCert == nil {
		return nil, fmt.Errorf("%w: the instance has no server CA", errInvalidCA)
	}

	certs, err := parseCACertificates([]byte(instance.ServerCaCert.Cert))
	if err != nil {
		return nil, err
	}

	var dnsNames []string
	for _, dnsName := range instance.DnsNames {
		dnsNames = append(dnsNames, dnsName.Name)
	}

	return &caBundle{certs: certs, version: instance.ServerCaCert.Sha1Fingerprint, dnsNames: dnsNames}, nil
}

func (*cloudSQLCAProvider) tlsConfig(auth token.Auth, bundle *caBundle, rootCAs *x509.CertPool) *tls.Config {
	connectionInfo := &cloudSQLConnectionInfo{
		rootCAs:    rootCAs,
		commonName: cloudSQLCommonName(auth.GCPIAM),
		dnsNames:   bundle.dnsNames,
	}

	return connectionInfo.tlsConfig()
}

// adminService creates the Admin API client on first use and not at startup, since a Gateway that
// never connects to Cloud SQL may have no Google credentials.
func (p *cloudSQLCAProvider) adminService(ctx context.Context) (*sqladmin.Service, error) {
	p.mu.Lock()
	defer p.mu.Unlock()

	if p.service == nil {
		// The client outlives the fetch that creates it, so it must not end with that fetch's context.
		service, err := sqladmin.NewService(context.WithoutCancel(ctx), p.options...)
		if err != nil {
			return nil, err
		}

		p.service = service
	}

	return p.service, nil
}

func cloudSQLCommonName(auth *token.GCPIAMAuth) string {
	return fmt.Sprintf("%s:%s", auth.ProjectID, auth.InstanceID)
}

type cloudSQLConnectionInfo struct {
	rootCAs    *x509.CertPool
	commonName string
	dnsNames   []string
}

// tlsConfig verifies the certificate of a Cloud SQL instance in three steps:
//
//  1. The certificate must chain to a CA in rootCAs.
//  2. The certificate is accepted if it is valid for one of the DNS names the Cloud SQL Admin API
//     lists for the instance.
//  3. Otherwise, it is accepted only if its common name matches "project:instance".
//
// The address the Gateway dials is not checked, since no Cloud SQL certificate carries it when it
// is an IP address.
func (c *cloudSQLConnectionInfo) tlsConfig() *tls.Config {
	config := backendtls.NewUpstreamTLSConfig(token.TLSClientModeVerifyCA, c.rootCAs)

	verifyChain := config.VerifyConnection
	config.VerifyConnection = func(cs tls.ConnectionState) error {
		if err := verifyChain(cs); err != nil {
			return err
		}

		return c.verify(cs.PeerCertificates[0])
	}

	return config
}

func (c *cloudSQLConnectionInfo) verify(cert *x509.Certificate) error {
	for _, dnsName := range c.dnsNames {
		if cert.VerifyHostname(dnsName) == nil {
			return nil
		}
	}

	if cert.Subject.CommonName == c.commonName {
		return nil
	}

	return fmt.Errorf("%w %q", errCloudSQLNameMismatch, c.commonName)
}
