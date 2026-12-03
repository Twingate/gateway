// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package postgres

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"

	"gateway/internal/token"
)

const testCAKey = "aws_iam/eu-west-1"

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

	manager, err := newTLSManager(x509.NewCertPool(), zap.NewNop())
	require.NoError(t, err)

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

func newTestCertificate(t *testing.T, commonName string, isCA bool, notAfter time.Time) *x509.Certificate {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: commonName},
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

		manager, err := newTLSManager(x509.NewCertPool(), zap.NewNop())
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

func TestTLSManager_TLSConfig_AWSIAM(t *testing.T) {
	certs, want := newTestCACerts(t, "Fetched CA")
	manager := newTestTLSManager(t, &stubCAServer{certs: certs})

	got := manager.tlsConfig(t.Context(), awsIAMAuth, token.TLSClientModeNone)

	require.NotNil(t, got)
	assert.False(t, got.InsecureSkipVerify, "hostname should be verified")
	assert.True(t, want.Equal(got.RootCAs))
}

func TestTLSManager_TLSConfig_Password(t *testing.T) {
	manager := newTestTLSManager(t, &stubCAServer{})

	assert.Nil(t, manager.tlsConfig(t.Context(), passwordAuth, token.TLSClientModeNone), "password follows the TLS mode")
}

func TestTLSManager_Get_FetchesOnce(t *testing.T) {
	certs, want := newTestCACerts(t, "Latest CA")
	server := &stubCAServer{certs: certs, version: "latest"}
	manager := newTestTLSManager(t, server)

	for range 2 {
		assert.True(t, want.Equal(manager.get(t.Context(), awsIAMAuth).pool))
	}

	assert.Equal(t, 1, server.calls())
	assert.True(t, x509.NewCertPool().Equal(manager.caPool), "the Gateway's CA pool is left as it was")
}

func TestTLSManager_Get_FailedFetchIsNotStored(t *testing.T) {
	server := &stubCAServer{errFrom: 1}
	manager := newTestTLSManager(t, server)

	for range 2 {
		assert.Same(t, manager.caPool, manager.get(t.Context(), awsIAMAuth).pool)
	}

	assert.Equal(t, 2, server.calls())
}

func TestTLSManager_Get_ServesCachedCopy(t *testing.T) {
	cached := &caBundle{pool: x509.NewCertPool(), cancelRefresh: func() {}, version: "cached"}
	server := &stubCAServer{version: "latest"}

	manager := newTestTLSManager(t, server)
	manager.cache.Add(testCAKey, cached)

	assert.Same(t, cached, manager.get(t.Context(), awsIAMAuth))
	assert.Zero(t, server.calls())
}

func TestTLSManager_Get_EvictsLeastRecentlyUsed(t *testing.T) {
	certs, _ := newTestCACerts(t, "Latest CA")
	manager := newTestTLSManager(t, &stubCAServer{certs: certs})
	manager.cache.Resize(2)

	for _, region := range []string{"eu-west-1", "us-east-1", "eu-west-1", "ap-south-1"} {
		manager.get(t.Context(), awsIAMAuthWithRegion(region))
	}

	assert.ElementsMatch(t, []string{"aws_iam/eu-west-1", "aws_iam/ap-south-1"}, manager.cache.Keys())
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
		assert.True(t, want.Equal(manager.get(t.Context(), awsIAMAuthWithRegion("us-east-1")).pool))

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
				assert.True(t, want.Equal(manager.get(t.Context(), awsIAMAuth).pool))
			})
		}

		// Every lookup is now waiting on the one refresh in flight.
		synctest.Wait()
		close(fetched)
		lookups.Wait()

		assert.Equal(t, 1, server.calls())
	})
}

func TestTLSManager_Refresh_ReplacesBundle(t *testing.T) {
	var refreshCancelled bool

	cached := &caBundle{
		pool:          x509.NewCertPool(),
		cancelRefresh: func() { refreshCancelled = true },
		version:       "cached",
	}
	certs, want := newTestCACerts(t, "Latest CA")

	server := &stubCAServer{certs: certs, version: "latest"}
	manager := newTestTLSManager(t, server)
	manager.cache.Add(testCAKey, cached)

	require.NoError(t, manager.refresh(t.Context(), awsIAMAuth, testCAKey))

	stored, _ := manager.cache.Peek(testCAKey)
	assert.True(t, want.Equal(stored.pool))
	assert.Equal(t, "latest", stored.version)
	assert.True(t, refreshCancelled, "the replaced bundle's refresh loop is stopped")
}

func TestTLSManager_Refresh_KeepsUnchangedBundle(t *testing.T) {
	cached := &caBundle{pool: x509.NewCertPool(), cancelRefresh: func() {}, version: "cached"}

	server := &stubCAServer{version: "cached"}
	manager := newTestTLSManager(t, server)
	manager.cache.Add(testCAKey, cached)

	require.NoError(t, manager.refresh(t.Context(), awsIAMAuth, testCAKey))

	stored, _ := manager.cache.Peek(testCAKey)
	assert.Same(t, cached, stored)
	assert.Equal(t, 1, server.calls())
}

func TestTLSManager_Refresh_KeepsCachedBundleWhenFetchFails(t *testing.T) {
	cached := &caBundle{pool: x509.NewCertPool(), cancelRefresh: func() {}, version: "cached"}

	server := &stubCAServer{errFrom: 1}
	manager := newTestTLSManager(t, server)
	manager.cache.Add(testCAKey, cached)

	require.ErrorIs(t, manager.refresh(t.Context(), awsIAMAuth, testCAKey), errCAServerDown)

	stored, _ := manager.cache.Peek(testCAKey)
	assert.Same(t, cached, stored)
}

func TestTLSManager_Fetch_Password(t *testing.T) {
	server := &stubCAServer{}
	manager := newTestTLSManager(t, server)

	got, err := manager.fetch(t.Context(), passwordAuth, "")

	require.NoError(t, err)
	assert.Same(t, manager.caPool, got.pool)
	assert.Zero(t, server.calls())
}

func TestTLSManager_RefreshLoop_RefreshesEachBundleOnItsOwnSchedule(t *testing.T) {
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

func TestGetCacheKey(t *testing.T) {
	tests := []struct {
		name string
		auth token.Auth
		want string
	}{
		{
			name: "an AWS region",
			auth: awsIAMAuth,
			want: "aws_iam/eu-west-1",
		},
		{
			name: "an auth type with no CA to fetch",
			auth: passwordAuth,
			want: "password",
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

	certs, version, err := provider.fetch(t.Context(), awsIAMAuth.AWSIAM, "")

	require.NoError(t, err)
	assert.Equal(t, []*x509.Certificate{rsa, ecc}, certs)
	assert.Equal(t, `"v1"`, version)
}

func TestAWSCAProvider_Fetch_NotModified(t *testing.T) {
	provider := newTestAWSCAProvider(t, func(w http.ResponseWriter, r *http.Request) {
		assert.Equal(t, `"v1"`, r.Header.Get("If-None-Match"))

		w.WriteHeader(http.StatusNotModified)
	})

	certs, version, err := provider.fetch(t.Context(), awsIAMAuth.AWSIAM, `"v1"`)

	require.ErrorIs(t, err, errCANotModified)
	assert.Nil(t, certs)
	assert.Empty(t, version)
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
			certs, version, err := provider.fetch(t.Context(), &token.AWSIAMAuth{Region: tt.region}, "")

			if tt.wantErrContains != "" {
				require.ErrorContains(t, err, tt.wantErrContains)
			} else {
				require.ErrorIs(t, err, tt.wantErr)
			}

			assert.Nil(t, certs)
			assert.Empty(t, version)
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
