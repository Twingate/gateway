// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package postgres

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"google.golang.org/api/option"
	"google.golang.org/api/sqladmin/v1"

	"gateway/internal/token"
	"gateway/test/data"
)

const (
	testAuthType  token.AuthType = "test"
	otherAuthType token.AuthType = "other"
	testCAKey                    = "test/db"

	testCARefreshInterval = 6 * time.Hour
)

var (
	testAuth  = token.Auth{Type: testAuthType, User: "db"}
	otherAuth = token.Auth{Type: otherAuthType, User: "db"}

	errCAProviderDown = errors.New("CA provider down")
)

type stubCAProvider struct {
	// onFetch runs at the start of every fetch, so a test can act while one is in flight.
	onFetch func()

	mu      sync.Mutex
	certs   []*x509.Certificate
	version string
	fetches int
	errFrom int // Fail every call from this one on; zero to fail none
}

func (*stubCAProvider) cacheKey(auth token.Auth) string {
	return fmt.Sprintf("%s/%s", auth.Type, auth.User)
}

func (*stubCAProvider) refreshInterval() time.Duration {
	return testCARefreshInterval
}

func (p *stubCAProvider) fetch(_ context.Context, _ token.Auth, version string) (*caBundle, error) {
	p.mu.Lock()
	p.fetches++
	certs, served := p.certs, p.version
	failed := p.errFrom > 0 && p.fetches >= p.errFrom
	p.mu.Unlock()

	if p.onFetch != nil {
		p.onFetch()
	}

	if failed {
		return nil, errCAProviderDown
	}

	if version != "" && version == served {
		return nil, errCANotModified
	}

	return &caBundle{certs: certs, version: served}, nil
}

func (*stubCAProvider) tlsConfig(_ token.Auth, _ *caBundle, rootCAs *x509.CertPool) *tls.Config {
	return &tls.Config{RootCAs: rootCAs, MinVersion: tls.VersionTLS12}
}

func (p *stubCAProvider) calls() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.fetches
}

func newTestCAManager(t *testing.T, provider caProvider) *caManager {
	t.Helper()

	manager, err := newCAManager(x509.NewCertPool(), zap.NewNop())
	require.NoError(t, err)

	manager.providers = map[token.AuthType]caProvider{testAuthType: provider}
	manager.start(t.Context())

	return manager
}

func newTestCACerts(t *testing.T, commonName string) ([]*x509.Certificate, *x509.CertPool) {
	t.Helper()

	cert := newTestCertificate(t, commonName, true, time.Now().Add(time.Hour))

	pool := x509.NewCertPool()
	pool.AddCert(cert)

	return []*x509.Certificate{cert}, pool
}

func newTestCertificate(
	t *testing.T, commonName string, isCA bool, notAfter time.Time, dnsNames ...string,
) *x509.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: commonName},
		DNSNames:              dnsNames,
		NotBefore:             time.Now().Add(-24 * time.Hour),
		NotAfter:              notAfter,
		IsCA:                  isCA,
		BasicConstraintsValid: true,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)

	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return certificate
}

type testCA struct {
	cert *x509.Certificate
	key  crypto.PrivateKey
}

func newTestCA(t *testing.T, certPEM, keyPEM []byte) *testCA {
	t.Helper()

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	require.NoError(t, err)

	return &testCA{cert: pair.Leaf, key: pair.PrivateKey}
}

func (ca *testCA) issue(t *testing.T, commonName string, dnsNames ...string) *x509.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		Subject:  pkix.Name{CommonName: commonName},
		DNSNames: dnsNames,
		NotAfter: ca.cert.NotAfter,
	}

	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	require.NoError(t, err)

	certificate, err := x509.ParseCertificate(der)
	require.NoError(t, err)

	return certificate
}

func encodeCertificates(ders ...[]byte) []byte {
	var bundle []byte

	for _, der := range ders {
		bundle = append(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}

	return bundle
}

func TestCAManager_TLSConfig(t *testing.T) {
	certs, want := newTestCACerts(t, "Latest CA")
	manager := newTestCAManager(t, &stubCAProvider{certs: certs, version: "latest"})

	got := manager.tlsConfig(t.Context(), testAuth, token.TLSClientModeNone)

	assert.True(t, want.Equal(got.RootCAs))
}

func TestCAManager_TLSConfig_WithoutProvider(t *testing.T) {
	tests := []struct {
		name    string
		tlsMode token.TLSClientMode
		wantNil bool
	}{
		{
			name:    "the TLS mode verifies the server",
			tlsMode: token.TLSClientModeVerifyFull,
		},
		{
			name:    "the TLS mode disables TLS",
			tlsMode: token.TLSClientModeNone,
			wantNil: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider := &stubCAProvider{}
			manager := newTestCAManager(t, provider)

			got := manager.tlsConfig(t.Context(), otherAuth, tt.tlsMode)

			if tt.wantNil {
				assert.Nil(t, got)
			} else {
				require.NotNil(t, got)
				assert.Same(t, manager.caPool, got.RootCAs)
			}

			assert.Zero(t, provider.calls())
		})
	}
}

func TestCAManager_Get_FetchesOnce(t *testing.T) {
	certs, want := newTestCACerts(t, "Latest CA")
	provider := &stubCAProvider{certs: certs, version: "latest"}
	manager := newTestCAManager(t, provider)

	for range 2 {
		entry := manager.get(t.Context(), provider, testAuth)
		assert.True(t, want.Equal(entry.pool))
	}

	assert.Equal(t, 1, provider.calls())
	assert.True(t, x509.NewCertPool().Equal(manager.caPool), "the Gateway's CA pool is left as it was")
}

func TestCAManager_Get_FailedFetchIsNotStored(t *testing.T) {
	provider := &stubCAProvider{errFrom: 1}
	manager := newTestCAManager(t, provider)

	for range 2 {
		entry := manager.get(t.Context(), provider, testAuth)
		assert.Same(t, manager.caPool, entry.pool)
		assert.Equal(t, &caBundle{}, entry.bundle)
	}

	assert.Equal(t, 2, provider.calls())
}

func TestCAManager_Get_ServesCachedCopy(t *testing.T) {
	cached := &caCacheEntry{bundle: &caBundle{version: "cached"}, pool: x509.NewCertPool(), cancelRefresh: func() {}}
	provider := &stubCAProvider{version: "latest"}

	manager := newTestCAManager(t, provider)
	manager.cache.Add(testCAKey, cached)

	assert.Same(t, cached, manager.get(t.Context(), provider, testAuth))
	assert.Zero(t, provider.calls())
}

func TestCAManager_Get_EvictsLeastRecentlyUsed(t *testing.T) {
	provider := &stubCAProvider{}
	manager := newTestCAManager(t, provider)
	manager.cache.Resize(2)

	for _, user := range []string{"first", "second", "first", "third"} {
		manager.get(t.Context(), provider, token.Auth{Type: testAuthType, User: user})
	}

	assert.ElementsMatch(t, []string{"test/first", "test/third"}, manager.cache.Keys())
}

func TestCAManager_Get_ProvidersDoNotWaitForEachOther(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certs, want := newTestCACerts(t, "Other CA")
		fetched := make(chan struct{})

		provider := &stubCAProvider{}
		provider.onFetch = func() { <-fetched }

		other := &stubCAProvider{certs: certs}
		manager := newTestCAManager(t, provider)
		manager.providers[otherAuthType] = other

		var lookup sync.WaitGroup
		lookup.Go(func() { manager.get(t.Context(), provider, testAuth) })

		// This fetch is now waiting on its provider, and a fetch from the other provider completes.
		synctest.Wait()

		entry := manager.get(t.Context(), other, otherAuth)
		assert.True(t, want.Equal(entry.pool))

		close(fetched)
		lookup.Wait()
	})
}

func TestCAManager_Refresh_ReplacesBundle(t *testing.T) {
	var refreshCancelled bool

	cached := &caCacheEntry{
		bundle:        &caBundle{version: "cached"},
		pool:          x509.NewCertPool(),
		cancelRefresh: func() { refreshCancelled = true },
	}
	certs, want := newTestCACerts(t, "Latest CA")

	provider := &stubCAProvider{certs: certs, version: "latest"}
	manager := newTestCAManager(t, provider)
	manager.cache.Add(testCAKey, cached)

	require.NoError(t, manager.refresh(t.Context(), provider, testAuth, testCAKey))

	stored, _ := manager.cache.Peek(testCAKey)
	assert.True(t, want.Equal(stored.pool))
	assert.Equal(t, "latest", stored.bundle.version)
	assert.True(t, refreshCancelled, "the replaced bundle's refresh loop is stopped")
}

func TestCAManager_Refresh_KeepsUnchangedBundle(t *testing.T) {
	cached := &caCacheEntry{bundle: &caBundle{version: "cached"}, pool: x509.NewCertPool(), cancelRefresh: func() {}}

	provider := &stubCAProvider{version: "cached"}
	manager := newTestCAManager(t, provider)
	manager.cache.Add(testCAKey, cached)

	require.NoError(t, manager.refresh(t.Context(), provider, testAuth, testCAKey))

	stored, _ := manager.cache.Peek(testCAKey)
	assert.Same(t, cached, stored)
	assert.Equal(t, 1, provider.calls())
}

func TestCAManager_Refresh_KeepsCachedBundleWhenFetchFails(t *testing.T) {
	cached := &caCacheEntry{bundle: &caBundle{version: "cached"}, pool: x509.NewCertPool(), cancelRefresh: func() {}}

	provider := &stubCAProvider{errFrom: 1}
	manager := newTestCAManager(t, provider)
	manager.cache.Add(testCAKey, cached)

	require.ErrorIs(t, manager.refresh(t.Context(), provider, testAuth, testCAKey), errCAProviderDown)

	stored, _ := manager.cache.Peek(testCAKey)
	assert.Same(t, cached, stored)
}

func TestCAManager_Get_ConcurrentLookupsShareARefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certs, want := newTestCACerts(t, "Latest CA")
		fetched := make(chan struct{})

		provider := &stubCAProvider{certs: certs}
		provider.onFetch = func() { <-fetched }

		manager := newTestCAManager(t, provider)

		var lookups sync.WaitGroup
		for range 20 {
			lookups.Go(func() {
				assert.True(t, want.Equal(manager.get(t.Context(), provider, testAuth).pool))
			})
		}

		// Every lookup is now waiting on the one refresh in flight.
		synctest.Wait()
		close(fetched)
		lookups.Wait()

		assert.Equal(t, 1, provider.calls())
	})
}

func TestCAManager_RefreshLoop_RefreshesEachBundleOnItsOwnSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		provider := &stubCAProvider{version: "latest"}
		manager := newTestCAManager(t, provider)

		manager.get(t.Context(), provider, token.Auth{Type: testAuthType, User: "first"})

		time.Sleep(time.Hour)

		manager.get(t.Context(), provider, token.Auth{Type: testAuthType, User: "second"})

		time.Sleep(testCARefreshInterval - time.Hour)
		synctest.Wait()
		assert.Equal(t, 3, provider.calls(), "only the first bundle is refreshed one interval after it was fetched")

		time.Sleep(time.Hour)
		synctest.Wait()
		assert.Equal(t, 4, provider.calls(), "the second bundle is refreshed one interval after it was fetched")

		time.Sleep(testCARefreshInterval - time.Hour)
		synctest.Wait()
		assert.Equal(t, 5, provider.calls(), "an unchanged bundle keeps being refreshed")
	})
}

func TestCAManager_Start_StopsRefreshLoopsWhenContextIsCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		provider := &stubCAProvider{version: "latest"}

		manager, err := newCAManager(x509.NewCertPool(), zap.NewNop())
		require.NoError(t, err)

		manager.providers = map[token.AuthType]caProvider{testAuthType: provider}

		ctx, cancel := context.WithCancel(t.Context())
		manager.start(ctx)

		manager.get(t.Context(), provider, token.Auth{Type: testAuthType, User: "first"})

		cancel()
		synctest.Wait()

		// The lookup's own context is still live, like a fetch that finished as the Gateway stopped.
		manager.get(t.Context(), provider, token.Auth{Type: testAuthType, User: "second"})

		time.Sleep(testCARefreshInterval)
		synctest.Wait()
		assert.Equal(t, 2, provider.calls(), "no refresh loop runs once the manager stopped")
	})
}

func TestParseCACertificates(t *testing.T) {
	valid := newTestCertificate(t, "Valid CA", true, time.Now().Add(time.Hour))
	expired := newTestCertificate(t, "Expired CA", true, time.Now().Add(-time.Hour))
	notCA := newTestCertificate(t, "db.acme.int", false, time.Now().Add(time.Hour))

	tests := []struct {
		name    string
		bundle  []byte
		want    []*x509.Certificate
		wantErr error
	}{
		{
			name:   "an expired CA certificate among valid ones",
			bundle: encodeCertificates(expired.Raw, valid.Raw),
			want:   []*x509.Certificate{expired, valid},
		},
		{
			name:    "no CA certificate inside its validity period",
			bundle:  encodeCertificates(expired.Raw),
			wantErr: errInvalidCA,
		},
		{
			name:    "a certificate that is not a CA",
			bundle:  encodeCertificates(valid.Raw, notCA.Raw),
			wantErr: errInvalidCA,
		},
		{
			name:    "a PEM block that is not a certificate",
			bundle:  encodeCertificates(valid.Raw, []byte("not a certificate")),
			wantErr: errInvalidCA,
		},
		{
			name:    "no PEM block",
			bundle:  []byte("not a certificate"),
			wantErr: errInvalidCA,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseCACertificates(tt.bundle)

			require.ErrorIs(t, err, tt.wantErr)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestAWSCABundleURL(t *testing.T) {
	tests := []struct {
		name   string
		region string
		want   string
	}{
		{
			name:   "commercial region",
			region: "eu-west-1",
			want:   "https://truststore.pki.rds.amazonaws.com/eu-west-1/eu-west-1-bundle.pem",
		},
		{
			name:   "GovCloud region",
			region: "us-gov-east-1",
			want:   "https://truststore.pki.us-gov-west-1.rds.amazonaws.com/us-gov-east-1/us-gov-east-1-bundle.pem",
		},
		{
			name:   "China region",
			region: "cn-northwest-1",
			want:   "https://rds-truststore.s3.cn-north-1.amazonaws.com.cn/cn-northwest-1/cn-northwest-1-bundle.pem",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, awsCABundleURL(tt.region))
		})
	}
}

// redirectTransport sends every request to the test server at address, whatever host it names.
type redirectTransport struct {
	address string
}

func (r redirectTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	req.URL.Scheme = "http"
	req.URL.Host = r.address

	return http.DefaultTransport.RoundTrip(req)
}

// newTestAWSCAProvider returns a provider whose requests all go to a test server that runs
// handler. With a nil handler, nothing listens at the server's address.
func newTestAWSCAProvider(t *testing.T, handler http.HandlerFunc) *awsCAProvider {
	t.Helper()

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	serverURL, err := url.Parse(server.URL)
	require.NoError(t, err)

	if handler == nil {
		server.Close()
	}

	provider := newAWSCAProvider()
	provider.client = &http.Client{Transport: redirectTransport{address: serverURL.Host}}

	return provider
}

func TestAWSCAProvider_CacheKey(t *testing.T) {
	assert.Equal(t, "aws_iam/eu-west-1", newAWSCAProvider().cacheKey(awsIAMAuth))
}

func TestAWSCAProvider_Fetch(t *testing.T) {
	rsa := newTestCertificate(t, "RSA CA", true, time.Now().Add(time.Hour))
	ecc := newTestCertificate(t, "ECC CA", true, time.Now().Add(time.Hour))

	provider := newTestAWSCAProvider(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/eu-west-1/eu-west-1-bundle.pem", r.URL.Path)
		assert.NotContains(t, r.Header, "If-None-Match")

		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write(encodeCertificates(rsa.Raw, ecc.Raw))
	})

	got, err := provider.fetch(t.Context(), awsIAMAuth, "")

	require.NoError(t, err)
	assert.Equal(t, &caBundle{certs: []*x509.Certificate{rsa, ecc}, version: `"v1"`}, got)
}

func TestAWSCAProvider_Fetch_NotModified(t *testing.T) {
	provider := newTestAWSCAProvider(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, `"v1"`, r.Header.Get("If-None-Match"))

		w.WriteHeader(http.StatusNotModified)
	})

	got, err := provider.fetch(t.Context(), awsIAMAuth, `"v1"`)

	require.ErrorIs(t, err, errCANotModified)
	assert.Nil(t, got)
}

func TestAWSCAProvider_Fetch_Error(t *testing.T) {
	rsa := newTestCertificate(t, "RSA CA", true, time.Now().Add(time.Hour))

	tests := []struct {
		name            string
		region          string
		handler         http.HandlerFunc
		wantErr         error
		wantErrContains string
	}{
		{
			name:   "AWS does not serve the region",
			region: "eu-west-1",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusForbidden)
			},
			wantErr: errUnexpectedHTTPStatus,
		},
		{
			name:   "not a bundle",
			region: "eu-west-1",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("<html>Sign in to the network</html>"))
			},
			wantErr: errInvalidCA,
		},
		{
			name:   "the answer is cut off",
			region: "eu-west-1",
			handler: func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Length", "4096")
				_, _ = w.Write(encodeCertificates(rsa.Raw))
			},
			wantErr: io.ErrUnexpectedEOF,
		},
		{
			name:    "the host cannot be reached",
			region:  "eu-west-1",
			wantErr: syscall.ECONNREFUSED,
		},
		{
			name:            "a region that makes no URL",
			region:          "eu-west-1\n",
			wantErrContains: "invalid control character in URL",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider := newTestAWSCAProvider(t, tt.handler)
			auth := token.Auth{Type: token.AuthTypeAWSIAM, AWSIAM: &token.AWSIAMAuth{Region: tt.region}}

			got, err := provider.fetch(t.Context(), auth, "")

			if tt.wantErrContains != "" {
				require.ErrorContains(t, err, tt.wantErrContains)
			} else {
				require.ErrorIs(t, err, tt.wantErr)
			}

			assert.Nil(t, got)
		})
	}
}

func TestAWSCAProvider_TLSConfig(t *testing.T) {
	_, rootCAs := newTestCACerts(t, "RDS CA")

	got := newAWSCAProvider().tlsConfig(awsIAMAuth, &caBundle{}, rootCAs)

	assert.Same(t, rootCAs, got.RootCAs)
	assert.False(t, got.InsecureSkipVerify)
}

// newTestCloudSQLCAProvider returns a provider whose Admin API requests all go to a test server that
// runs handler. With a nil handler, nothing listens at the server's address.
func newTestCloudSQLCAProvider(t *testing.T, handler http.HandlerFunc) *cloudSQLCAProvider {
	t.Helper()

	server := httptest.NewServer(handler)
	t.Cleanup(server.Close)

	if handler == nil {
		server.Close()
	}

	provider := newCloudSQLCAProvider()
	provider.options = []option.ClientOption{option.WithEndpoint(server.URL), option.WithoutAuthentication()}

	return provider
}

func TestCloudSQLCAProvider_CacheKey(t *testing.T) {
	assert.Equal(t, "gcp_iam/acme-int:db", newCloudSQLCAProvider().cacheKey(gcpIAMAuth))
}

func TestCloudSQLCAProvider_Fetch(t *testing.T) {
	const dnsName = "db.us-central1.sql.goog."

	regional := newTestCertificate(t, "Regional CA", true, time.Now().Add(time.Hour))
	root := newTestCertificate(t, "Root CA", true, time.Now().Add(time.Hour))

	instance := &sqladmin.DatabaseInstance{
		ServerCaCert: &sqladmin.SslCert{
			Cert:            string(encodeCertificates(regional.Raw, root.Raw)),
			Sha1Fingerprint: "0a1b2c3d",
		},
		DnsNames: []*sqladmin.DnsNameMapping{{Name: dnsName}},
	}

	provider := newTestCloudSQLCAProvider(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/projects/acme-int/instances/db", r.URL.Path)
		assert.Equal(t, "serverCaCert(cert,sha1Fingerprint),dnsNames/name", r.URL.Query().Get("fields"))

		assert.NoError(t, json.NewEncoder(w).Encode(instance))
	})

	got, err := provider.fetch(t.Context(), gcpIAMAuth, "")

	require.NoError(t, err)

	want := &caBundle{
		certs:    []*x509.Certificate{regional, root},
		version:  "0a1b2c3d",
		dnsNames: []string{dnsName},
	}
	assert.Equal(t, want, got)
}

func TestCloudSQLCAProvider_Fetch_Error(t *testing.T) {
	tests := []struct {
		name            string
		instance        *sqladmin.DatabaseInstance
		wantErr         error
		wantErrContains string
	}{
		{
			name:     "the instance has no server CA",
			instance: &sqladmin.DatabaseInstance{},
			wantErr:  errInvalidCA,
		},
		{
			name:     "the server CA is not a certificate",
			instance: &sqladmin.DatabaseInstance{ServerCaCert: &sqladmin.SslCert{Cert: "not a certificate"}},
			wantErr:  errInvalidCA,
		},
		{
			name:            "the Gateway may not read the instance",
			wantErrContains: "HTTP response code 403",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			provider := newTestCloudSQLCAProvider(t, func(w http.ResponseWriter, _ *http.Request) {
				if tt.instance == nil {
					w.WriteHeader(http.StatusForbidden)

					return
				}

				assert.NoError(t, json.NewEncoder(w).Encode(tt.instance))
			})

			got, err := provider.fetch(t.Context(), gcpIAMAuth, "")

			if tt.wantErrContains != "" {
				require.ErrorContains(t, err, tt.wantErrContains)
			} else {
				require.ErrorIs(t, err, tt.wantErr)
			}

			assert.Nil(t, got)
		})
	}
}

func TestCloudSQLCAProvider_Fetch_NoCredentials(t *testing.T) {
	provider := &cloudSQLCAProvider{options: []option.ClientOption{
		option.WithAuthCredentialsFile(option.ServiceAccount, filepath.Join(t.TempDir(), "missing.json")),
	}}

	_, err := provider.fetch(t.Context(), gcpIAMAuth, "")

	require.ErrorIs(t, err, fs.ErrNotExist)
}

func TestCloudSQLCAProvider_TLSConfig(t *testing.T) {
	const listedName = "db.us-central1.sql.goog."

	serverCA := newTestCA(t, data.ProxyCert, data.ProxyKey)

	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(serverCA.cert)

	tests := []struct {
		name    string
		bundle  *caBundle
		cert    *x509.Certificate
		wantErr error
	}{
		{
			name:   "a certificate with the name the bundle lists",
			bundle: &caBundle{dnsNames: []string{listedName}},
			cert:   serverCA.issue(t, "", "db.us-central1.sql.goog"),
		},
		{
			name:   "a certificate with the common name of the instance in the project the GAT names",
			bundle: &caBundle{},
			cert:   serverCA.issue(t, "acme-int:db"),
		},
		{
			name:    "a certificate with another instance's common name",
			bundle:  &caBundle{},
			cert:    serverCA.issue(t, "acme-int:other"),
			wantErr: errCloudSQLNameMismatch,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := (&cloudSQLCAProvider{}).tlsConfig(gcpIAMAuth, tt.bundle, rootCAs)

			err := got.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{tt.cert}})

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestCloudSQLConnectionInfo_TLSConfig_VerifyFull(t *testing.T) {
	const listedName = "db.us-central1.sql.goog."

	sharedCA := newTestCA(t, data.ProxyCert, data.ProxyKey)
	untrusted := newTestCA(t, data.ServerCert, data.ServerKey).issue(t, "", "db.us-central1.sql.goog")

	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(sharedCA.cert)

	config := (&cloudSQLConnectionInfo{rootCAs: rootCAs, commonName: "acme-int:db", dnsNames: []string{listedName}}).tlsConfig()

	tests := []struct {
		name    string
		cert    *x509.Certificate
		wantErr error
	}{
		{
			name: "a certificate from the shared CA with the listed name",
			// The Admin API lists the name with a trailing dot. A certificate name without the dot
			// still matches it.
			cert: sharedCA.issue(t, "", "db.us-central1.sql.goog"),
		},
		{
			name:    "a certificate from the shared CA with another instance's name",
			cert:    sharedCA.issue(t, "", "other.us-central1.sql.goog"),
			wantErr: errCloudSQLNameMismatch,
		},
		{
			name:    "a certificate from another CA with the listed name",
			cert:    untrusted,
			wantErr: x509.UnknownAuthorityError{Cert: untrusted},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := config.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{tt.cert}})

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestCloudSQLConnectionInfo_TLSConfig_VerifyCA(t *testing.T) {
	serverCA := newTestCA(t, data.ProxyCert, data.ProxyKey)

	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(serverCA.cert)

	config := (&cloudSQLConnectionInfo{rootCAs: rootCAs, commonName: "acme-int:db"}).tlsConfig()

	tests := []struct {
		name    string
		cert    *x509.Certificate
		wantErr error
	}{
		{
			name: "a certificate from the server CA with the common name of the instance",
			cert: serverCA.issue(t, "acme-int:db"),
		},
		{
			name:    "a certificate from the server CA with another instance's common name",
			cert:    serverCA.issue(t, "acme-int:other"),
			wantErr: errCloudSQLNameMismatch,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := config.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{tt.cert}})

			require.ErrorIs(t, err, tt.wantErr)
		})
	}
}

func TestCloudSQLConnectionInfo_Verify(t *testing.T) {
	const (
		commonName = "acme-int:db"
		listedName = "db.us-central1.sql.goog."
	)

	notAfter := time.Now().Add(time.Hour)

	tests := []struct {
		name     string
		cert     *x509.Certificate
		dnsNames []string
		wantErr  error
	}{
		{
			name:     "the certificate contains the listed name",
			cert:     newTestCertificate(t, "", false, notAfter, listedName),
			dnsNames: []string{listedName},
		},
		{
			name:     "the certificate lacks the listed name and has the common name of the instance",
			cert:     newTestCertificate(t, commonName, false, notAfter, "other.us-central1.sql.goog"),
			dnsNames: []string{listedName},
		},
		{
			name:     "the certificate lacks the listed name and has another instance's common name",
			cert:     newTestCertificate(t, "acme-int:other", false, notAfter, "other.us-central1.sql.goog"),
			dnsNames: []string{listedName},
			wantErr:  errCloudSQLNameMismatch,
		},
		{
			name:    "the Admin API lists no name and the certificate has no common name",
			cert:    newTestCertificate(t, "", false, notAfter, listedName),
			wantErr: errCloudSQLNameMismatch,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := (&cloudSQLConnectionInfo{commonName: commonName, dnsNames: tt.dnsNames}).verify(tt.cert)

			assert.ErrorIs(t, err, tt.wantErr)
		})
	}
}
