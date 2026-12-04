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
	"gateway/internal/config"
	"gateway/internal/token"
	"gateway/internal/util/useragent"
)

const (
	maxCachedTLSConfigs = 1024
	caFetchTimeout      = 5 * time.Second
)

var (
	errInvalidCA     = errors.New("invalid CA")
	errCANotModified = errors.New("CA bundle not modified")
)

// tlsCacheKey names the CA bundle that a cached TLS config trusts.
type tlsCacheKey struct {
	authType token.AuthType
	// name is the AWS region, or the Cloud SQL instance as "project:instance".
	name string
}

func (k tlsCacheKey) String() string {
	return fmt.Sprintf("%s/%s", k.authType, k.name)
}

type tlsCacheEntry struct {
	config        *tls.Config
	cancelRefresh context.CancelFunc
}

// tlsManager builds upstream TLS configs, caching each one built from fetched CA certificates and refreshing it in its own loop.
type tlsManager struct {
	aws      *awsCAProvider
	cloudSQL *cloudSQLCAProvider

	systemPool *x509.CertPool
	// caPool is the system pool with the configured CA bundles added.
	caPool    *x509.CertPool
	logger    *zap.Logger
	cache     *lru.Cache[tlsCacheKey, *tlsCacheEntry]
	refreshes singleflight.Group
	// stopped is closed when the Gateway stops, which ends every refresh loop.
	stopped <-chan struct{}
}

func newTLSManager(caBundles []config.UpstreamTrustedCABundle, logger *zap.Logger) (*tlsManager, error) {
	systemPool, err := x509.SystemCertPool()
	if err != nil {
		return nil, fmt.Errorf("failed to load the system cert pool: %w", err)
	}

	caPool, err := backendtls.NewCAPool(caBundles)
	if err != nil {
		return nil, err
	}

	aws := newAWSCAProvider()

	cache, err := lru.NewWithEvict(maxCachedTLSConfigs, func(key tlsCacheKey, entry *tlsCacheEntry) {
		entry.cancelRefresh()

		// An ETag that outlives its TLS config gets "not modified" answers with no config to keep.
		if key.authType == token.AuthTypeAWSIAM {
			aws.removeVersion(key.name)
		}
	})
	if err != nil {
		return nil, fmt.Errorf("failed to create the TLS config cache: %w", err)
	}

	return &tlsManager{
		aws:        aws,
		cloudSQL:   newCloudSQLCAProvider(),
		systemPool: systemPool,
		caPool:     caPool,
		logger:     logger,
		cache:      cache,
	}, nil
}

func (m *tlsManager) start(ctx context.Context) {
	m.stopped = ctx.Done()
}

// config returns the TLS config for connecting to the database.
func (m *tlsManager) config(ctx context.Context, auth token.Auth, tlsMode token.TLSClientMode) *tls.Config {
	switch auth.Type {
	case token.AuthTypeAWSIAM, token.AuthTypeGCPIAM:
		// The cached config is shared by every connection, and the caller sets a server name on its copy.
		return m.get(ctx, auth).Clone()
	case token.AuthTypePassword:
		fallthrough
	default:
		return backendtls.NewUpstreamTLSConfig(tlsMode, m.getBasePool(auth))
	}
}

// get returns the database's cached TLS config, or one trusting only the auth type's base pool when the fetch fails.
func (m *tlsManager) get(ctx context.Context, auth token.Auth) *tls.Config {
	key := getCacheKey(auth)

	if cached, ok := m.cache.Get(key); ok {
		return cached.config
	}

	// Lookups of the same key share a refresh.
	_, _, _ = m.refreshes.Do(key.String(), func() (any, error) {
		return nil, m.refresh(ctx, auth, key)
	})

	if cached, ok := m.cache.Get(key); ok {
		return cached.config
	}

	return m.newTLSConfig(auth, nil, nil)
}

func (m *tlsManager) refresh(ctx context.Context, auth token.Auth, key tlsCacheKey) error {
	fetchCtx, cancel := context.WithTimeout(ctx, caFetchTimeout)
	defer cancel()

	tlsConfig, err := m.fetch(fetchCtx, auth)
	if errors.Is(err, errCANotModified) {
		return nil
	}

	if err != nil {
		m.logger.Warn("Failed to fetch the upstream CA bundle", zap.Stringer("ca_bundle", key), zap.Error(err))

		return err
	}

	m.logger.Info("Fetched the upstream CA bundle", zap.Stringer("ca_bundle", key))

	if cached, ok := m.cache.Peek(key); ok {
		cached.cancelRefresh()
	}

	// The loop outlives the lookup that fetched the certificates, until the config is replaced or evicted.
	refreshCtx, cancelRefresh := context.WithCancel(context.WithoutCancel(ctx))

	go m.refreshLoop(refreshCtx, auth, key)

	m.cache.Add(key, &tlsCacheEntry{config: tlsConfig, cancelRefresh: cancelRefresh})

	return nil
}

// fetch returns a TLS config trusting the database's fetched CAs, or errCANotModified when the source serves them unchanged.
func (m *tlsManager) fetch(ctx context.Context, auth token.Auth) (*tls.Config, error) {
	var (
		certs    []*x509.Certificate
		dnsNames []string
		err      error
	)

	switch auth.Type {
	case token.AuthTypeAWSIAM:
		certs, err = m.aws.fetch(ctx, auth.AWSIAM)
	case token.AuthTypeGCPIAM:
		certs, dnsNames, err = m.cloudSQL.fetch(ctx, auth.GCPIAM)
	case token.AuthTypePassword:
		fallthrough
	default:
	}

	if err != nil {
		return nil, err
	}

	return m.newTLSConfig(auth, certs, dnsNames), nil
}

// newTLSConfig returns a TLS config that trusts certs besides the auth type's base pool.
func (m *tlsManager) newTLSConfig(auth token.Auth, certs []*x509.Certificate, dnsNames []string) *tls.Config {
	rootCAs := m.getBasePool(auth)
	for _, cert := range certs {
		rootCAs.AddCert(cert)
	}

	switch auth.Type {
	case token.AuthTypeGCPIAM:
		connectionInfo := &cloudSQLConnectionInfo{
			rootCAs:    rootCAs,
			commonName: cloudSQLCommonName(auth.GCPIAM.ProjectID, auth.GCPIAM.InstanceID),
			dnsNames:   dnsNames,
		}

		return connectionInfo.tlsConfig()
	case token.AuthTypeAWSIAM, token.AuthTypePassword:
		fallthrough
	default:
		return backendtls.NewUpstreamTLSConfig(token.TLSClientModeVerifyFull, rootCAs)
	}
}

// refreshLoop refreshes the config cached under key at its auth type's interval, until ctx is canceled or the Gateway shutdowns.
func (m *tlsManager) refreshLoop(ctx context.Context, auth token.Auth, key tlsCacheKey) {
	interval, ok := getRefreshInterval(auth)
	if !ok {
		return
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-m.stopped:
			return
		case <-ticker.C:
			_, _, _ = m.refreshes.Do(key.String(), func() (any, error) {
				return nil, m.refresh(ctx, auth, key)
			})
		}
	}
}

// getBasePool returns the CAs an auth type trusts besides those fetched for it.
func (m *tlsManager) getBasePool(auth token.Auth) *x509.CertPool {
	switch auth.Type {
	case token.AuthTypeAWSIAM:
		// An RDS Proxy certificate chains to a public CA that is not in the RDS CA bundle.
		return m.systemPool.Clone()
	case token.AuthTypePassword:
		return m.caPool
	case token.AuthTypeGCPIAM:
		fallthrough
	default:
		return x509.NewCertPool()
	}
}

func getCacheKey(auth token.Auth) tlsCacheKey {
	switch auth.Type {
	case token.AuthTypeAWSIAM:
		return tlsCacheKey{authType: auth.Type, name: auth.AWSIAM.Region}
	case token.AuthTypeGCPIAM:
		return tlsCacheKey{authType: auth.Type, name: cloudSQLCommonName(auth.GCPIAM.ProjectID, auth.GCPIAM.InstanceID)}
	case token.AuthTypePassword:
		fallthrough
	default:
		return tlsCacheKey{authType: auth.Type}
	}
}

func getRefreshInterval(auth token.Auth) (time.Duration, bool) {
	switch auth.Type {
	case token.AuthTypeAWSIAM:
		return awsCARefreshInterval, true
	case token.AuthTypeGCPIAM:
		return cloudSQLCARefreshInterval, true
	case token.AuthTypePassword:
		fallthrough
	default:
		return 0, false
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

	mu sync.Mutex
	// versions holds the ETag of the CA bundle last fetched for each region.
	versions map[string]string
}

func newAWSCAProvider() *awsCAProvider {
	return &awsCAProvider{
		client:   &http.Client{Transport: useragent.Transport{}},
		versions: make(map[string]string),
	}
}

// fetch returns the region's CA certificates, or errCANotModified when AWS still serves the bundle it last returned.
func (p *awsCAProvider) fetch(ctx context.Context, auth *token.AWSIAMAuth) ([]*x509.Certificate, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, awsCABundleURL(auth.Region), nil)
	if err != nil {
		return nil, err
	}

	p.mu.Lock()
	version := p.versions[auth.Region]
	p.mu.Unlock()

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

	p.mu.Lock()
	p.versions[auth.Region] = resp.Header.Get("ETag")
	p.mu.Unlock()

	return certs, nil
}

// removeVersion drops the region's ETag, so the next fetch returns its CA certificates again.
func (p *awsCAProvider) removeVersion(region string) {
	p.mu.Lock()
	defer p.mu.Unlock()

	delete(p.versions, region)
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

// fetch returns the instance's server CA certificates and the DNS names the Admin API lists for it.
func (p *cloudSQLCAProvider) fetch(ctx context.Context, auth *token.GCPIAMAuth) ([]*x509.Certificate, []string, error) {
	service, err := p.adminService(ctx)
	if err != nil {
		return nil, nil, err
	}

	instance, err := service.Instances.Get(auth.ProjectID, auth.InstanceID).
		Fields("serverCaCert/cert", "dnsNames/name").
		Context(ctx).
		Do()
	if err != nil {
		return nil, nil, err
	}

	if instance.ServerCaCert == nil {
		return nil, nil, fmt.Errorf("%w: the instance has no server CA", errInvalidCA)
	}

	certs, err := parseCACertificates([]byte(instance.ServerCaCert.Cert))
	if err != nil {
		return nil, nil, err
	}

	var dnsNames []string
	for _, dnsName := range instance.DnsNames {
		dnsNames = append(dnsNames, dnsName.Name)
	}

	return certs, dnsNames, nil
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

func cloudSQLCommonName(project, instance string) string {
	return fmt.Sprintf("%s:%s", project, instance)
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
	verifyChain := backendtls.VerifyCertificateChain(c.rootCAs)

	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // #nosec G402 -- The certificate is verified in VerifyConnection
		VerifyConnection: func(cs tls.ConnectionState) error {
			if err := verifyChain(cs); err != nil {
				return err
			}

			return c.verifyCloudSQLInstance(cs.PeerCertificates[0])
		},
	}
}

func (c *cloudSQLConnectionInfo) verifyCloudSQLInstance(cert *x509.Certificate) error {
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
