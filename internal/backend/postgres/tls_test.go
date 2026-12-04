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
	"io"
	"io/fs"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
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

var testCAKey = tlsCacheKey{authType: token.AuthTypeAWSIAM, name: "eu-west-1"}

var gcpIAMAuth = token.Auth{
	Type: token.AuthTypeGCPIAM,
	User: "db@acme-int.iam",
	GCPIAM: &token.GCPIAMAuth{
		ImpersonateServiceAccount: "db@acme-int.iam.gserviceaccount.com",
		ProjectID:                 "acme-int",
		InstanceID:                "db",
	},
}

var errCAServerDown = errors.New("CA server down")

// stubCAServer serves CA bundles from memory, so tests can run inside a synctest bubble.
type stubCAServer struct {
	// onFetch runs at the start of every request, so a test can act while one is in flight.
	onFetch func(req *http.Request)

	mu      sync.Mutex
	certs   []*x509.Certificate
	version string
	fetches int
	errFrom int // Fail every request from this one on; zero to fail none
}

func (s *stubCAServer) RoundTrip(req *http.Request) (*http.Response, error) {
	s.mu.Lock()
	s.fetches++
	certs, served := s.certs, s.version
	failed := s.errFrom > 0 && s.fetches >= s.errFrom
	s.mu.Unlock()

	if s.onFetch != nil {
		s.onFetch(req)
	}

	if failed {
		return nil, errCAServerDown
	}

	resp := httptest.NewRecorder()

	if served != "" && req.Header.Get("If-None-Match") == served {
		resp.WriteHeader(http.StatusNotModified)

		return resp.Result(), nil
	}

	resp.Header().Set("ETag", served)

	for _, cert := range certs {
		_, _ = resp.Write(encodeCertificates(cert.Raw))
	}

	return resp.Result(), nil
}

func (s *stubCAServer) calls() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.fetches
}

func newTestTLSManager(t *testing.T, server *stubCAServer) *tlsManager {
	t.Helper()

	manager, err := newTLSManager(nil, zap.NewNop())
	require.NoError(t, err)

	// An empty system pool differs from the configured one, and its merged pools can be compared.
	manager.systemPool = x509.NewCertPool()
	_, manager.caPool = newTestCACerts(t, "Configured CA")
	manager.aws.client = &http.Client{Transport: server}
	manager.start(t.Context())

	return manager
}

func awsIAMAuthWithRegion(region string) token.Auth {
	return token.Auth{Type: token.AuthTypeAWSIAM, AWSIAM: &token.AWSIAMAuth{Region: region}}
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

func TestTLSManager_Start_StopsRefreshLoopsWhenContextIsCanceled(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certs, _ := newTestCACerts(t, "Latest CA")
		server := &stubCAServer{certs: certs, version: "latest"}

		manager, err := newTLSManager(nil, zap.NewNop())
		require.NoError(t, err)

		manager.aws.client = &http.Client{Transport: server}

		ctx, cancel := context.WithCancel(t.Context())
		manager.start(ctx)

		manager.get(t.Context(), awsIAMAuthWithRegion("eu-west-1"))

		cancel()
		synctest.Wait()

		// The lookup's own context is still live, like a fetch that finished as the Gateway stopped.
		manager.get(t.Context(), awsIAMAuthWithRegion("us-east-1"))

		time.Sleep(awsCARefreshInterval)
		synctest.Wait()
		assert.Equal(t, 2, server.calls(), "no refresh loop runs once the manager stopped")
	})
}

func TestTLSManager_Config_AWSIAM(t *testing.T) {
	system, want := newTestCACerts(t, "System CA")
	certs, _ := newTestCACerts(t, "Fetched CA")
	want.AddCert(certs[0])

	manager := newTestTLSManager(t, &stubCAServer{certs: certs})
	manager.systemPool.AddCert(system[0])

	got := manager.config(t.Context(), awsIAMAuth, token.TLSClientModeNone)

	require.NotNil(t, got)
	assert.False(t, got.InsecureSkipVerify, "hostname should be verified")
	assert.True(t, want.Equal(got.RootCAs), "the system and fetched CAs are trusted, the configured ones are not")

	got.ServerName = "db.acme.int"
	other := manager.config(t.Context(), awsIAMAuth, token.TLSClientModeNone)
	assert.Empty(t, other.ServerName, "a connection's server name stays out of the cached config")
}

func TestTLSManager_Config_GCPIAM(t *testing.T) {
	serverCA := newTestCA(t, data.ProxyCert, data.ProxyKey)
	configuredCA := newTestCA(t, data.ServerCert, data.ServerKey)

	manager, err := newTLSManager(nil, zap.NewNop())
	require.NoError(t, err)

	manager.caPool = x509.NewCertPool()
	manager.caPool.AddCert(configuredCA.cert)
	manager.cloudSQL = newTestCloudSQLCAProvider(t, func(w http.ResponseWriter, _ *http.Request) {
		instance := &sqladmin.DatabaseInstance{
			ServerCaCert: &sqladmin.SslCert{Cert: string(data.ProxyCert)},
			DnsNames:     []*sqladmin.DnsNameMapping{{Name: "db.us-central1.sql.goog."}},
		}
		assert.NoError(t, json.NewEncoder(w).Encode(instance))
	})
	manager.start(t.Context())

	config := manager.config(t.Context(), gcpIAMAuth, token.TLSClientModeNone)
	cert := serverCA.issue(t, "", "db.us-central1.sql.goog")

	require.NoError(t, config.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}))

	untrusted := configuredCA.issue(t, "", "db.us-central1.sql.goog")
	err = config.VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{untrusted}})
	require.ErrorIs(t, err, x509.UnknownAuthorityError{Cert: untrusted}, "the configured CAs are not trusted")
}

func TestTLSManager_Config_Password(t *testing.T) {
	manager := newTestTLSManager(t, &stubCAServer{})

	got := manager.config(t.Context(), passwordAuth, token.TLSClientModeVerifyFull)

	require.NotNil(t, got)
	assert.Same(t, manager.caPool, got.RootCAs, "the configured CAs are trusted")
	assert.Nil(t, manager.config(t.Context(), passwordAuth, token.TLSClientModeNone), "password follows the TLS mode")
}

func TestTLSManager_Get_FetchesOnce(t *testing.T) {
	certs, want := newTestCACerts(t, "Latest CA")
	server := &stubCAServer{certs: certs, version: "latest"}
	manager := newTestTLSManager(t, server)

	for range 2 {
		assert.True(t, want.Equal(manager.get(t.Context(), awsIAMAuth).RootCAs))
	}

	assert.Equal(t, 1, server.calls())
	assert.True(t, x509.NewCertPool().Equal(manager.systemPool), "the system pool is left as it was")
}

func TestTLSManager_Get_FailedFetchIsNotStored(t *testing.T) {
	system, _ := newTestCACerts(t, "System CA")
	server := &stubCAServer{errFrom: 1}

	manager := newTestTLSManager(t, server)
	manager.systemPool.AddCert(system[0])

	for range 2 {
		assert.True(t, manager.systemPool.Equal(manager.get(t.Context(), awsIAMAuth).RootCAs), "only the system CAs are trusted")
	}

	assert.Equal(t, 2, server.calls())
}

func TestTLSManager_Get_FailedFetch_GCPIAM(t *testing.T) {
	systemCA := newTestCA(t, data.ProxyCert, data.ProxyKey)

	manager := newTestTLSManager(t, &stubCAServer{})
	manager.systemPool.AddCert(systemCA.cert)
	manager.cloudSQL = newTestCloudSQLCAProvider(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})

	cert := systemCA.issue(t, "acme-int:db")
	err := manager.get(t.Context(), gcpIAMAuth).VerifyConnection(tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}})
	require.ErrorIs(t, err, x509.UnknownAuthorityError{Cert: cert}, "no CA is trusted")
}

func TestTLSManager_Get_ServesCachedCopy(t *testing.T) {
	cached := &tlsCacheEntry{config: &tls.Config{MinVersion: tls.VersionTLS13}, cancelRefresh: func() {}}
	server := &stubCAServer{version: "latest"}

	manager := newTestTLSManager(t, server)
	manager.cache.Add(testCAKey, cached)

	assert.Same(t, cached.config, manager.get(t.Context(), awsIAMAuth))
	assert.Zero(t, server.calls())
}

func TestTLSManager_Get_EvictsLeastRecentlyUsed(t *testing.T) {
	certs, want := newTestCACerts(t, "Latest CA")
	manager := newTestTLSManager(t, &stubCAServer{certs: certs, version: "latest"})
	manager.cache.Resize(2)

	for _, region := range []string{"eu-west-1", "us-east-1", "eu-west-1", "ap-south-1"} {
		manager.get(t.Context(), awsIAMAuthWithRegion(region))
	}

	wantKeys := []tlsCacheKey{
		{authType: token.AuthTypeAWSIAM, name: "eu-west-1"},
		{authType: token.AuthTypeAWSIAM, name: "ap-south-1"},
	}
	assert.ElementsMatch(t, wantKeys, manager.cache.Keys())

	evicted := manager.get(t.Context(), awsIAMAuthWithRegion("us-east-1"))
	assert.True(t, want.Equal(evicted.RootCAs), "the CAs of an evicted region are fetched again")
}

func TestTLSManager_Get_KeysDoNotWaitForEachOther(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certs, want := newTestCACerts(t, "Other CA")
		fetched := make(chan struct{})

		server := &stubCAServer{certs: certs}
		server.onFetch = func(req *http.Request) {
			if strings.Contains(req.URL.Path, "eu-west-1") {
				<-fetched
			}
		}

		manager := newTestTLSManager(t, server)

		var lookup sync.WaitGroup
		lookup.Go(func() { manager.get(t.Context(), awsIAMAuth) })

		// This fetch is now waiting on the server, and a fetch for another region completes.
		synctest.Wait()
		assert.True(t, want.Equal(manager.get(t.Context(), awsIAMAuthWithRegion("us-east-1")).RootCAs))

		close(fetched)
		lookup.Wait()
	})
}

func TestTLSManager_Get_ConcurrentLookupsShareARefresh(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		certs, want := newTestCACerts(t, "Latest CA")
		fetched := make(chan struct{})

		server := &stubCAServer{certs: certs}
		server.onFetch = func(*http.Request) { <-fetched }

		manager := newTestTLSManager(t, server)

		var lookups sync.WaitGroup
		for range 20 {
			lookups.Go(func() {
				assert.True(t, want.Equal(manager.get(t.Context(), awsIAMAuth).RootCAs))
			})
		}

		// Every lookup is now waiting on the one refresh in flight.
		synctest.Wait()
		close(fetched)
		lookups.Wait()

		assert.Equal(t, 1, server.calls())
	})
}

func TestTLSManager_Refresh_ReplacesConfig(t *testing.T) {
	var refreshCancelled bool

	cached := &tlsCacheEntry{
		config:        &tls.Config{MinVersion: tls.VersionTLS13},
		cancelRefresh: func() { refreshCancelled = true },
	}
	certs, want := newTestCACerts(t, "Latest CA")

	server := &stubCAServer{certs: certs, version: "latest"}
	manager := newTestTLSManager(t, server)
	manager.aws.versions[testCAKey.name] = "cached"
	manager.cache.Add(testCAKey, cached)

	require.NoError(t, manager.refresh(t.Context(), awsIAMAuth, testCAKey))

	stored, _ := manager.cache.Peek(testCAKey)
	assert.True(t, want.Equal(stored.config.RootCAs))
	assert.True(t, refreshCancelled, "the replaced config's refresh loop is stopped")
}

func TestTLSManager_Refresh_KeepsUnchangedConfig(t *testing.T) {
	cached := &tlsCacheEntry{config: &tls.Config{MinVersion: tls.VersionTLS13}, cancelRefresh: func() {}}

	server := &stubCAServer{version: "cached"}
	manager := newTestTLSManager(t, server)
	manager.aws.versions[testCAKey.name] = "cached"
	manager.cache.Add(testCAKey, cached)

	require.NoError(t, manager.refresh(t.Context(), awsIAMAuth, testCAKey))

	stored, _ := manager.cache.Peek(testCAKey)
	assert.Same(t, cached, stored)
	assert.Equal(t, 1, server.calls())
}

func TestTLSManager_Refresh_KeepsCachedConfigWhenFetchFails(t *testing.T) {
	cached := &tlsCacheEntry{config: &tls.Config{MinVersion: tls.VersionTLS13}, cancelRefresh: func() {}}

	server := &stubCAServer{errFrom: 1}
	manager := newTestTLSManager(t, server)
	manager.cache.Add(testCAKey, cached)

	require.ErrorIs(t, manager.refresh(t.Context(), awsIAMAuth, testCAKey), errCAServerDown)

	stored, _ := manager.cache.Peek(testCAKey)
	assert.Same(t, cached, stored)
}

func TestTLSManager_RefreshLoop_RefreshesEachConfigOnItsOwnSchedule(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		cert := newTestCertificate(t, "Latest CA", true, time.Now().AddDate(1, 0, 0))
		server := &stubCAServer{certs: []*x509.Certificate{cert}, version: "latest"}
		manager := newTestTLSManager(t, server)

		manager.get(t.Context(), awsIAMAuthWithRegion("eu-west-1"))
		time.Sleep(time.Hour)
		manager.get(t.Context(), awsIAMAuthWithRegion("us-east-1"))

		time.Sleep(awsCARefreshInterval - time.Hour)
		synctest.Wait()
		assert.Equal(t, 3, server.calls(), "only the first bundle is refreshed one interval after it was fetched")

		time.Sleep(time.Hour)
		synctest.Wait()
		assert.Equal(t, 4, server.calls(), "the second bundle is refreshed one interval after it was fetched")

		time.Sleep(awsCARefreshInterval - time.Hour)
		synctest.Wait()
		assert.Equal(t, 5, server.calls(), "an unchanged bundle keeps being refreshed")
	})
}

func TestTLSManager_GetBasePool_UnknownAuthType(t *testing.T) {
	manager := newTestTLSManager(t, &stubCAServer{})

	assert.True(t, x509.NewCertPool().Equal(manager.getBasePool(token.Auth{Type: "unknown"})), "no CA is trusted")
}

func TestGetCacheKey(t *testing.T) {
	tests := []struct {
		name string
		auth token.Auth
		want tlsCacheKey
	}{
		{
			name: "an AWS region",
			auth: awsIAMAuth,
			want: tlsCacheKey{authType: token.AuthTypeAWSIAM, name: "eu-west-1"},
		},
		{
			name: "a Cloud SQL instance",
			auth: gcpIAMAuth,
			want: tlsCacheKey{authType: token.AuthTypeGCPIAM, name: "acme-int:db"},
		},
		{
			name: "an auth type with no CA to fetch",
			auth: passwordAuth,
			want: tlsCacheKey{authType: token.AuthTypePassword},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, getCacheKey(tt.auth))
		})
	}
}

func TestGetRefreshInterval(t *testing.T) {
	tests := []struct {
		name   string
		auth   token.Auth
		want   time.Duration
		wantOK bool
	}{
		{
			name:   "an AWS region",
			auth:   awsIAMAuth,
			want:   awsCARefreshInterval,
			wantOK: true,
		},
		{
			name:   "a Cloud SQL instance",
			auth:   gcpIAMAuth,
			want:   cloudSQLCARefreshInterval,
			wantOK: true,
		},
		{
			name: "an auth type with no CA to fetch",
			auth: passwordAuth,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := getRefreshInterval(tt.auth)

			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.wantOK, ok)
		})
	}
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

func TestAWSCAProvider_Fetch(t *testing.T) {
	rsa := newTestCertificate(t, "RSA CA", true, time.Now().Add(time.Hour))
	ecc := newTestCertificate(t, "ECC CA", true, time.Now().Add(time.Hour))

	provider := newTestAWSCAProvider(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/eu-west-1/eu-west-1-bundle.pem", r.URL.Path)
		assert.NotContains(t, r.Header, "If-None-Match")

		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write(encodeCertificates(rsa.Raw, ecc.Raw))
	})

	certs, err := provider.fetch(t.Context(), awsIAMAuth.AWSIAM)

	require.NoError(t, err)
	assert.Equal(t, []*x509.Certificate{rsa, ecc}, certs)
}

func TestAWSCAProvider_Fetch_NotModified(t *testing.T) {
	rsa := newTestCertificate(t, "RSA CA", true, time.Now().Add(time.Hour))

	provider := newTestAWSCAProvider(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("If-None-Match") == `"v1"` {
			w.WriteHeader(http.StatusNotModified)

			return
		}

		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write(encodeCertificates(rsa.Raw))
	})

	certs, err := provider.fetch(t.Context(), awsIAMAuth.AWSIAM)

	require.NoError(t, err)
	assert.Equal(t, []*x509.Certificate{rsa}, certs)

	certs, err = provider.fetch(t.Context(), awsIAMAuth.AWSIAM)

	require.ErrorIs(t, err, errCANotModified)
	assert.Nil(t, certs)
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
			certs, err := provider.fetch(t.Context(), &token.AWSIAMAuth{Region: tt.region})

			if tt.wantErrContains != "" {
				require.ErrorContains(t, err, tt.wantErrContains)
			} else {
				require.ErrorIs(t, err, tt.wantErr)
			}

			assert.Nil(t, certs)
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

func TestCloudSQLCAProvider_Fetch(t *testing.T) {
	const dnsName = "db.us-central1.sql.goog."

	regional := newTestCertificate(t, "Regional CA", true, time.Now().Add(time.Hour))
	root := newTestCertificate(t, "Root CA", true, time.Now().Add(time.Hour))

	instance := &sqladmin.DatabaseInstance{
		ServerCaCert: &sqladmin.SslCert{
			Cert: string(encodeCertificates(regional.Raw, root.Raw)),
		},
		DnsNames: []*sqladmin.DnsNameMapping{{Name: dnsName}},
	}

	provider := newTestCloudSQLCAProvider(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, "/v1/projects/acme-int/instances/db", r.URL.Path)
		assert.Equal(t, "serverCaCert/cert,dnsNames/name", r.URL.Query().Get("fields"))

		assert.NoError(t, json.NewEncoder(w).Encode(instance))
	})

	certs, dnsNames, err := provider.fetch(t.Context(), gcpIAMAuth.GCPIAM)

	require.NoError(t, err)
	assert.Equal(t, []*x509.Certificate{regional, root}, certs)
	assert.Equal(t, []string{dnsName}, dnsNames)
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

			certs, dnsNames, err := provider.fetch(t.Context(), gcpIAMAuth.GCPIAM)

			if tt.wantErrContains != "" {
				require.ErrorContains(t, err, tt.wantErrContains)
			} else {
				require.ErrorIs(t, err, tt.wantErr)
			}

			assert.Nil(t, certs)
			assert.Nil(t, dnsNames)
		})
	}
}

func TestCloudSQLCAProvider_Fetch_NoCredentials(t *testing.T) {
	provider := &cloudSQLCAProvider{options: []option.ClientOption{
		option.WithAuthCredentialsFile(option.ServiceAccount, filepath.Join(t.TempDir(), "missing.json")),
	}}

	_, _, err := provider.fetch(t.Context(), gcpIAMAuth.GCPIAM)

	require.ErrorIs(t, err, fs.ErrNotExist)
}

func TestCloudSQLConnectionInfo_TLSConfig_VerifyFull(t *testing.T) {
	listedNames := []string{"custom.domain.int.", "db.us-central1.sql.goog."}

	sharedCA := newTestCA(t, data.ProxyCert, data.ProxyKey)
	untrusted := newTestCA(t, data.ServerCert, data.ServerKey).issue(t, "", "db.us-central1.sql.goog")

	rootCAs := x509.NewCertPool()
	rootCAs.AddCert(sharedCA.cert)

	config := (&cloudSQLConnectionInfo{rootCAs: rootCAs, commonName: "acme-int:db", dnsNames: listedNames}).tlsConfig()

	tests := []struct {
		name    string
		cert    *x509.Certificate
		wantErr error
	}{
		{
			name: "a certificate from the shared CA with a listed name",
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
			name:    "a certificate from another CA with a listed name",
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

func TestCloudSQLConnectionInfo_VerifyCloudSQLInstance(t *testing.T) {
	const commonName = "acme-int:db"

	listedNames := []string{"custom.domain.int.", "db.us-central1.sql.goog."}
	notAfter := time.Now().Add(time.Hour)

	tests := []struct {
		name     string
		cert     *x509.Certificate
		dnsNames []string
		wantErr  error
	}{
		{
			name:     "the certificate contains a listed name",
			cert:     newTestCertificate(t, "", false, notAfter, listedNames[1]),
			dnsNames: listedNames,
		},
		{
			name:     "the certificate lacks the listed names and has the common name of the instance",
			cert:     newTestCertificate(t, commonName, false, notAfter, "other.us-central1.sql.goog"),
			dnsNames: listedNames,
		},
		{
			name:     "the certificate lacks the listed names and has another instance's common name",
			cert:     newTestCertificate(t, "acme-int:other", false, notAfter, "other.us-central1.sql.goog"),
			dnsNames: listedNames,
			wantErr:  errCloudSQLNameMismatch,
		},
		{
			name:    "the Admin API lists no name and the certificate has no common name",
			cert:    newTestCertificate(t, "", false, notAfter, listedNames[1]),
			wantErr: errCloudSQLNameMismatch,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := (&cloudSQLConnectionInfo{commonName: commonName, dnsNames: tt.dnsNames}).verifyCloudSQLInstance(tt.cert)

			assert.ErrorIs(t, err, tt.wantErr)
		})
	}
}
