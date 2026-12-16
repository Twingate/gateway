// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package ssh

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/hashicorp/vault/api/auth/approle"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"golang.org/x/crypto/ssh"

	vaultapi "github.com/hashicorp/vault/api"

	gatewayconfig "gateway/internal/config"
	"gateway/internal/frontend"
	"gateway/internal/logging"
	"gateway/internal/token"
	"gateway/internal/util/testutil"
	"gateway/internal/vault"
)

func TestProxy_ProxiesConnection(t *testing.T) {
	// The one intentional overlap with the lower layers: a real client handshake through the
	// accept loop, then a direct-tcpip round-trip to the echo upstream, proving the full wiring.
	sshProxy := newTestProxy(t)
	upstream := newEchoServer(t, caPublicKey(t, sshProxy.config.caProvider.gatewayUserCA()))
	listener := newTestListener(t, upstream.addr)

	startDone := make(chan error, 1)

	go func() {
		startDone <- sshProxy.Start(t.Context(), listener)
	}()

	clientConn, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)

	// The handshake also proves both auth legs: dialDownstream verifies the proxy's host
	// certificate, and the upstream authenticates the proxy's user certificate.
	client, err := dialDownstream(t, sshProxy, clientConn)
	require.NoError(t, err)

	tunnel, err := client.Dial("tcp", "10.0.0.1:80")
	require.NoError(t, err)

	_, err = tunnel.Write([]byte("ping"))
	require.NoError(t, err)
	assert.Equal(t, "ping", string(readInFull(t, tunnel, len("ping"))))

	// The identity the upstream saw is the proxy's, not the downstream client's.
	username, userCert := upstream.identity()
	assert.Equal(t, testProxyUsername, username)
	require.NotNil(t, userCert)
	assert.Equal(t, []string{testProxyUsername}, userCert.ValidPrincipals)

	require.NoError(t, client.Close())

	// The served connection is removed from the map once serving completes.
	require.Eventually(t, func() bool {
		return connCount(sshProxy) == 0
	}, testTimeout, 10*time.Millisecond, "served connection was not removed from the map")

	// Closing the listener makes Accept return net.ErrClosed, so Start returns cleanly.
	require.NoError(t, listener.Close())
	require.NoError(t, waitErr(t, startDone))
}

func TestProxy_StartFailure(t *testing.T) {
	// Start brings up the CA synchronously and returns any failure before the accept loop.
	authMethod, err := approle.NewAppRoleAuth("role-id", &approle.SecretID{FromString: "secret-id"})
	require.NoError(t, err)

	sshProxy := newTestProxy(t)
	sshProxy.config.caProvider = &vaultCAProvider{
		vault: &vault.Vault{
			Client:     newDeadVaultCA(t).client,
			AuthMethod: authMethod,
			Logger:     zap.NewNop(),
		},
	}

	err = sshProxy.Start(t.Context(), newTestListener(t, "unused:22"))
	require.ErrorContains(t, err, "failed to login to Vault")
}

func TestProxy_AcceptError(t *testing.T) {
	// A non-ErrClosed accept error is logged and stops the loop.
	core, logs := observer.New(zap.ErrorLevel)
	logger := logging.NewNop()
	logger.System = zap.New(core)
	sshProxy := newTestProxyWithLogger(t, logger)

	listener := newTestListener(t, "unused:22")

	// An already-expired deadline makes the real listener's Accept fail with a deadline error,
	// which is not net.ErrClosed.
	tcpListener, ok := listener.Listener.(*net.TCPListener)
	require.True(t, ok)
	require.NoError(t, tcpListener.SetDeadline(time.Now()))

	startDone := make(chan error, 1)

	go func() {
		startDone <- sshProxy.Start(t.Context(), listener)
	}()

	require.NoError(t, waitErr(t, startDone))

	assert.NotEmpty(t, logs.FilterMessage("Failed to accept incoming connection").All())
}

func TestProxy_ServeConnPanicRecovered(t *testing.T) {
	// A panic while serving one connection is recovered: the accept loop keeps running and
	// the next connection is served end to end.
	sshProxy := newTestProxy(t)
	upstream := newEchoServer(t, caPublicKey(t, sshProxy.config.caProvider.gatewayUserCA()))
	listener := newTestListener(t, upstream.addr)
	listener.panicConns = 1

	startDone := make(chan error, 1)

	go func() {
		startDone <- sshProxy.Start(t.Context(), listener)
	}()

	// The first connection panics the proxy's serving goroutine...
	panicConn, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)

	t.Cleanup(func() { _ = panicConn.Close() })

	// ...and the proxy still proxies the next connection.
	clientConn, err := net.Dial("tcp", listener.Addr().String())
	require.NoError(t, err)

	client, err := dialDownstream(t, sshProxy, clientConn)
	require.NoError(t, err)

	tunnel, err := client.Dial("tcp", "10.0.0.1:80")
	require.NoError(t, err)

	_, err = tunnel.Write([]byte("ping"))
	require.NoError(t, err)
	assert.Equal(t, "ping", string(readInFull(t, tunnel, len("ping"))))

	require.NoError(t, client.Close())
	require.NoError(t, listener.Close())
	require.NoError(t, waitErr(t, startDone))
}

func TestCloseOnPanic_CleanupPanicRecovered(t *testing.T) {
	// closeOnPanic is the outermost defer in every serving goroutine, so a panic in its
	// cleanup must be recovered too rather than escape and crash the process.
	core, logs := observer.New(zap.ErrorLevel)
	logger := zap.New(core)

	require.NotPanics(t, func() {
		defer closeOnPanic(logger, func() { panic("cleanup boom") })

		panic("serve boom")
	})

	assert.Equal(t, 2, logs.Len())
	assert.Equal(t, "Recovered from panic", logs.All()[0].Message)
	assert.Equal(t, "Recovered from panic during cleanup", logs.All()[1].Message)
}

func TestProxy_DownstreamHandshakeFailure(t *testing.T) {
	tests := []struct {
		name string
		run  func(t *testing.T, clientConn net.Conn)
	}{
		{
			name: "client sends non-SSH bytes",
			run: func(t *testing.T, clientConn net.Conn) {
				t.Helper()

				// A version line followed by a garbage packet whose declared length is
				// over the protocol maximum, which the key exchange rejects (a bare garbage
				// line would leave the server waiting for a packet).
				garbagePacket := append([]byte("SSH-2.0-garbage\r\n"), bytes.Repeat([]byte{0xff}, 32)...)

				_, err := clientConn.Write(garbagePacket)
				require.NoError(t, err)
			},
		},
		{
			name: "client closes before handshaking",
			run: func(t *testing.T, clientConn net.Conn) {
				t.Helper()

				require.NoError(t, clientConn.Close())
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sshProxy := newTestProxy(t)
			clientConn, serverConn := newDownstreamConn(t, "unused:22")

			serveDone := make(chan error, 1)

			go func() {
				serveDone <- sshProxy.serveConn(t.Context(), serverConn)
			}()

			tt.run(t, clientConn)

			// The handshake error is surfaced, the connection is closed and never tracked.
			require.Error(t, waitErr(t, serveDone))
			assertNetConnClosed(t, clientConn)
			assert.Zero(t, connCount(sshProxy))
		})
	}
}

func TestProxy_UpstreamFailures(t *testing.T) {
	// Each case breaks one rung of the upstream ladder with a real failure mechanism; the
	// downstream handshake succeeds first, then the error is surfaced, the downstream connection
	// is torn down, and nothing is left tracked.
	tests := []struct {
		name      string
		setup     func(t *testing.T, sshProxy *Proxy) string
		wantErr   string
		wantLabel string
	}{
		{
			name: "upstream config build failure",
			setup: func(t *testing.T, sshProxy *Proxy) string {
				t.Helper()

				// The proxy signs a fresh user certificate per connection; a stub CA that
				// fails to sign breaks that before anything is dialed.
				fake := newFakeCAProvider(sshProxy.config.caProvider)
				fake.user = &stubCA{
					signer:  testSigner(t),
					errFrom: 1,
				}
				sshProxy.config.caProvider = fake

				return "unused:22"
			},
			wantErr:   "failed to sign user certificate",
			wantLabel: "upstream_config",
		},
		{
			name: "upstream dial failure",
			setup: func(t *testing.T, _ *Proxy) string {
				t.Helper()

				return closedPort(t)
			},
			wantErr:   "connection refused",
			wantLabel: "unreachable_upstream",
		},
		{
			name: "upstream SSH handshake failure",
			setup: func(t *testing.T, _ *Proxy) string {
				t.Helper()

				// The upstream accepts the TCP connection then closes it without an SSH
				// handshake.
				listener, err := net.Listen("tcp", "127.0.0.1:0")
				require.NoError(t, err)

				t.Cleanup(func() { _ = listener.Close() })

				go func() {
					conn, err := listener.Accept()
					if err != nil {
						return
					}

					_ = conn.Close()
				}()

				return listener.Addr().String()
			},
			wantErr:   "ssh: handshake failed",
			wantLabel: "login_rejected",
		},
		{
			name: "upstream host key not trusted",
			setup: func(t *testing.T, sshProxy *Proxy) string {
				t.Helper()

				// Upstream host verification rejects the key the upstream presents.
				fake := newFakeCAProvider(sshProxy.config.caProvider)
				fake.rejectUpstreamHost = true
				sshProxy.config.caProvider = fake

				return newEchoServer(t, caPublicKey(t, sshProxy.config.caProvider.gatewayUserCA())).addr
			},
			wantErr:   "ssh: handshake failed",
			wantLabel: "login_rejected",
		},
		{
			name: "upstream rejects the proxy's user certificate",
			setup: func(t *testing.T, _ *Proxy) string {
				t.Helper()

				// The upstream trusts a different user CA than the one signing the proxy's
				// certificates.
				return newEchoServer(t, testSigner(t).PublicKey()).addr
			},
			wantErr:   "unable to authenticate",
			wantLabel: "login_rejected",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			core, logs := observer.New(zap.InfoLevel)
			logger := logging.NewNop()
			logger.Audit = logging.NewAuditLogger(zap.New(core))
			sshProxy := newTestProxy(t)
			upstreamAddr := tt.setup(t, sshProxy)

			clientConn, pipeConn := testutil.TCPPipe(t)
			serverConn := newProxyConn(pipeConn, upstreamAddr, logger)

			serveDone := make(chan error, 1)

			go func() {
				serveDone <- sshProxy.serveConn(t.Context(), serverConn)
			}()

			// The downstream handshake succeeds; the proxy fails only at the upstream step.
			client, err := dialDownstream(t, sshProxy, clientConn)
			require.NoError(t, err)

			require.ErrorContains(t, waitErr(t, serveDone), tt.wantErr)

			connectLogs := logs.FilterMessage("ssh.connect").All()
			require.Len(t, connectLogs, 1)
			assert.Equal(t, tt.wantLabel, connectLogs[0].ContextMap()["error"])

			// The downstream connection is torn down and was never tracked.
			assertConnClosed(t, client.Conn)
			assert.Zero(t, connCount(sshProxy))
		})
	}
}

func TestProxy_ClosesUpstreamOnPanicBeforeServe(t *testing.T) {
	// A panic after the upstream is dialed but before serve() takes ownership must not leak the
	// upstream connection. ssh.NewClientConn signs a userauth request with the proxy's user
	// signer during the upstream handshake, so a signer that panics injects the panic there.
	sshProxy := newTestProxy(t)
	sshProxy.config.userSigner = panicOnSignSigner{sshProxy.config.userSigner}

	upstreamAddr, upstreamConn := newBareUpstream(t)
	clientConn, serverConn := newDownstreamConn(t, upstreamAddr)

	var recovered any

	done := make(chan struct{})

	go func() {
		defer close(done)
		defer func() { recovered = recover() }()

		_ = sshProxy.serveConn(t.Context(), serverConn)
	}()

	// The downstream handshake succeeds before the proxy dials the upstream.
	_, err := dialDownstream(t, sshProxy, clientConn)
	require.NoError(t, err)

	// The upstream handshake panics, and the deferred cleanup closes the upstream connection
	// and stops tracking the connection.
	waitDone(t, done)
	require.NotNil(t, recovered, "serveConn did not panic")
	assertNetConnClosed(t, <-upstreamConn)
	assert.Zero(t, connCount(sshProxy))
}

func TestProxy_RejectsWhenShuttingDown(t *testing.T) {
	sshProxy := newTestProxy(t)
	sshProxy.Shutdown(t.Context())

	clientConn, serverConn := newDownstreamConn(t, "unused:22")

	require.ErrorIs(t, sshProxy.serveConn(t.Context(), serverConn), errShuttingDown)
	assertNetConnClosed(t, clientConn)
}

func TestProxy_Shutdown_ClosesActiveConnection(t *testing.T) {
	sshProxy := newTestProxy(t)
	upstream := newEchoServer(t, caPublicKey(t, sshProxy.config.caProvider.gatewayUserCA()))

	clientConn, serverConn := newDownstreamConn(t, upstream.addr)

	serveDone := make(chan error, 1)

	go func() {
		serveDone <- sshProxy.serveConn(t.Context(), serverConn)
	}()

	client, err := dialDownstream(t, sshProxy, clientConn)
	require.NoError(t, err)

	// The proxy answers a global request only once both handshakes complete and the connection
	// pair is serving.
	_, _, err = client.SendRequest("keepalive@openssh.com", true, nil)
	require.NoError(t, err)

	sshProxy.Shutdown(t.Context())

	// Shutdown returns only after the connection finished serving and untracked itself.
	assert.Zero(t, connCount(sshProxy))
	assertConnClosed(t, client.Conn)
	require.NoError(t, waitErr(t, serveDone))
}

func TestProxy_Shutdown_ClosesConnectionDuringHandshake(t *testing.T) {
	sshProxy := newTestProxy(t)

	// The client never sends its SSH version, so the proxy stays in the downstream handshake.
	clientConn, serverConn := newDownstreamConn(t, "unused:22")

	serveDone := make(chan error, 1)

	go func() {
		serveDone <- sshProxy.serveConn(t.Context(), serverConn)
	}()

	require.Eventually(t, func() bool {
		return connCount(sshProxy) == 1
	}, testTimeout, 10*time.Millisecond, "connection was not tracked")

	sshProxy.Shutdown(t.Context())

	assert.Zero(t, connCount(sshProxy))
	assertNetConnClosed(t, clientConn)
	require.Error(t, waitErr(t, serveDone))
}

func TestProxy_CancelClosesStalledUpstreamHandshake(t *testing.T) {
	// The gateway cancels the context before it shuts the proxy down, so a stalled upstream
	// handshake has to end on cancel or Shutdown would wait for it forever.
	sshProxy := newTestProxy(t)

	upstreamAddr, upstreamConn := newStalledUpstream(t)
	clientConn, serverConn := newDownstreamConn(t, upstreamAddr)

	ctx, cancel := context.WithCancel(t.Context())
	serveDone := make(chan error, 1)

	go func() {
		serveDone <- sshProxy.serveConn(ctx, serverConn)
	}()

	_, err := dialDownstream(t, sshProxy, clientConn)
	require.NoError(t, err)

	accepted := <-upstreamConn

	cancel()

	require.Error(t, waitErr(t, serveDone))
	assertNetConnClosed(t, accepted)
}

// testProxyUsername is the username the test proxy presents to upstream servers.
const testProxyUsername = "proxy-user"

// fakeCAProvider is a caProvider whose CAs a test sets directly, so failure paths can
// inject stub CAs without a real backend.
type fakeCAProvider struct {
	host, user ca

	// rejectUpstreamHost makes upstreamHostKeyCallback reject the upstream host key, so a
	// test can exercise the proxy's upstream host-verification failure path.
	rejectUpstreamHost bool
}

func (p *fakeCAProvider) Start(_ context.Context) error {
	return nil
}

func (p *fakeCAProvider) gatewayHostCA() ca { return p.host }
func (p *fakeCAProvider) gatewayUserCA() ca { return p.user }

func (p *fakeCAProvider) upstreamHostKeyCallback(_ context.Context, _ string) (ssh.HostKeyCallback, error) {
	return func(_ string, _ net.Addr, _ ssh.PublicKey) error {
		if p.rejectUpstreamHost {
			return errors.New("upstream host key rejected")
		}

		return nil
	}, nil
}

// newFakeCAProvider returns a fake seeded with the given provider's CAs, so a
// test can replace a single CA while leaving the rest intact.
func newFakeCAProvider(current caProvider) *fakeCAProvider {
	return &fakeCAProvider{
		host: current.gatewayHostCA(),
		user: current.gatewayUserCA(),
	}
}

// newTestProxy builds a Proxy in local CA mode, so tests can drive Serve/serveConn
// directly without going through Start.
func newTestProxy(t *testing.T) *Proxy {
	t.Helper()

	return newTestProxyWithLogger(t, logging.NewNop())
}

// newTestProxyWithLogger is newTestProxy logging to the given logger, so a test can assert on
// log output.
func newTestProxyWithLogger(t *testing.T, logger logging.Logger) *Proxy {
	t.Helper()

	config, err := NewConfig(&gatewayconfig.SessionRecordingConfig{}, &gatewayconfig.SSHConfig{
		CA: gatewayconfig.SSHCAConfig{
			Local: &gatewayconfig.SSHCALocalConfig{PrivateKeyFile: "../../../test/data/ssh/ca/ca"},
		},
		Gateway: gatewayconfig.SSHGatewayConfig{Username: testProxyUsername},
	}, logger)
	require.NoError(t, err)

	return NewProxy(*config)
}

// caPublicKey returns the public key of the given certificate authority.
func caPublicKey(t *testing.T, authority ca) ssh.PublicKey {
	t.Helper()

	pub, err := authority.publicKey(t.Context())
	require.NoError(t, err)

	return pub
}

// echoServer is a minimal in-memory upstream SSH server: it authenticates the proxy's user
// certificate against the user CA it trusts (capturing the presented identity), accepts
// direct-tcpip channels whose bytes it echoes back, and discards everything else.
type echoServer struct {
	addr string

	mu       sync.Mutex
	username string
	userCert *ssh.Certificate
}

func newEchoServer(t *testing.T, userCAPub ssh.PublicKey) *echoServer {
	t.Helper()

	server := &echoServer{}

	checker := &ssh.CertChecker{
		IsUserAuthority: func(auth ssh.PublicKey) bool {
			return keysEqual(auth, userCAPub)
		},
	}

	config := &ssh.ServerConfig{
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			permissions, err := checker.Authenticate(meta, key)
			if err != nil {
				return nil, err
			}

			server.captureIdentity(meta.User(), key)

			return permissions, nil
		},
	}
	config.AddHostKey(testSigner(t))

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	t.Cleanup(func() { _ = listener.Close() })

	server.addr = listener.Addr().String()

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}

		server.serve(conn, config)
	}()

	return server
}

func (s *echoServer) serve(netConn net.Conn, config *ssh.ServerConfig) {
	conn, channels, requests, err := ssh.NewServerConn(netConn, config)
	if err != nil {
		_ = netConn.Close()

		return
	}

	defer conn.Close()

	go ssh.DiscardRequests(requests)

	for newChannel := range channels {
		if newChannel.ChannelType() != "direct-tcpip" {
			_ = newChannel.Reject(ssh.UnknownChannelType, "only direct-tcpip channels are supported")

			continue
		}

		ch, chRequests, err := newChannel.Accept()
		if err != nil {
			continue
		}

		go ssh.DiscardRequests(chRequests)

		go func() {
			defer ch.Close()

			_, _ = io.Copy(ch, ch)
		}()
	}
}

// captureIdentity records the username and the user certificate presented during authentication.
func (s *echoServer) captureIdentity(username string, key ssh.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.username = username
	s.userCert, _ = key.(*ssh.Certificate)
}

// identity returns the username and user certificate captured during public-key authentication.
func (s *echoServer) identity() (username string, userCert *ssh.Certificate) {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.username, s.userCert
}

// The test GAT claims describe a resource whose address is a wildcard, so the host certificate is
// signed for the host the connection requested plus the resource's aliases, never the address.
const (
	testRequestedHost   = "resource.corp.internal"
	testResourceAddress = "*.corp.internal"
	testResourceAlias   = "resource.internal"
)

// newProxyConn wraps conn in the frontend.ProxyConn the proxy serves, with test GAT claims and
// the address of the upstream the proxy dials.
func newProxyConn(conn net.Conn, upstreamAddr string, logger logging.Logger) *frontend.ProxyConn {
	upstreamHost, port, _ := net.SplitHostPort(upstreamAddr)
	upstreamPort, _ := strconv.Atoi(port)

	proxyConn := frontend.NewProxyConn(conn, nil, nil, logger,
		frontend.CreateProxyConnMetrics(prometheus.NewRegistry()))
	proxyConn.Claims = &token.GATClaims{
		Resource: token.Resource{
			ID:              "resource-1",
			Address:         testResourceAddress,
			Aliases:         []string{testResourceAlias},
			GatewayMetadata: token.GatewayMetadata{Upstream: token.Upstream{Port: upstreamPort}},
		},
	}
	proxyConn.RequestedHost = testRequestedHost
	proxyConn.UpstreamHost = upstreamHost
	proxyConn.ID = "test-conn-id"

	return proxyConn
}

// newDownstreamConn returns the two ends of the proxy's downstream connection: the raw client
// end and the server end wrapped as the frontend.Conn the proxy serves; upstreamAddr is the
// upstream the proxy dials.
func newDownstreamConn(t *testing.T, upstreamAddr string) (client net.Conn, server *frontend.ProxyConn) {
	t.Helper()

	clientConn, serverConn := testutil.TCPPipe(t)

	return clientConn, newProxyConn(serverConn, upstreamAddr, logging.NewNop())
}

// testListener is a real loopback listener presenting accepted connections as the frontend.Conn
// values the proxy's accept loop expects; the proxy dials upstreamAddr for each of them.
type testListener struct {
	net.Listener

	upstreamAddr string

	// panicConns is how many accepted connections to wrap as panickingConn, so the proxy's
	// serving goroutine panics on them.
	panicConns int
}

// panickingConn panics when the proxy starts serving it, so the accept loop's recovery is
// exercised without depending on any production nil-deref.
type panickingConn struct{ frontend.Conn }

func (panickingConn) GATClaims() *token.GATClaims { panic("injected serve panic") }

func newTestListener(t *testing.T, upstreamAddr string) *testListener {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	t.Cleanup(func() { _ = listener.Close() })

	return &testListener{Listener: listener, upstreamAddr: upstreamAddr}
}

func (l *testListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}

	proxyConn := newProxyConn(conn, l.upstreamAddr, logging.NewNop())

	if l.panicConns > 0 {
		l.panicConns--

		return panickingConn{proxyConn}, nil
	}

	return proxyConn, nil
}

// dialDownstream completes a real SSH client handshake with the proxy over clientConn,
// verifying the proxy's host certificate against its host CA, and returns the SSH client.
func dialDownstream(t *testing.T, sshProxy *Proxy, clientConn net.Conn) (*ssh.Client, error) {
	t.Helper()

	hostCAPub := caPublicKey(t, sshProxy.config.caProvider.gatewayHostCA())
	checker := &ssh.CertChecker{
		IsHostAuthority: func(auth ssh.PublicKey, _ string) bool {
			return keysEqual(auth, hostCAPub)
		},
	}

	clientConfig := &ssh.ClientConfig{
		User: "downstream-client",
		HostKeyCallback: func(addr string, remote net.Addr, key ssh.PublicKey) error {
			// checker.CheckHostKey skips hostname verification when the principal list is empty.
			cert, ok := key.(*ssh.Certificate)
			require.True(t, ok)
			assert.ElementsMatch(t, []string{testRequestedHost, testResourceAlias}, cert.ValidPrincipals)

			return checker.CheckHostKey(addr, remote, key)
		},
		HostKeyAlgorithms: []string{ssh.CertAlgoECDSA384v01},
	}

	conn, channels, requests, err := ssh.NewClientConn(
		clientConn,
		net.JoinHostPort(testRequestedHost, "22"),
		clientConfig,
	)
	if err != nil {
		return nil, err
	}

	return ssh.NewClient(conn, channels, requests), nil
}

// panicOnSignSigner is an ssh.Signer whose Sign panics, used to inject a panic into the upstream
// handshake after the upstream connection has been dialed.
type panicOnSignSigner struct{ ssh.Signer }

func (panicOnSignSigner) Sign(_ io.Reader, _ []byte) (*ssh.Signature, error) {
	panic("injected upstream handshake panic")
}

// newBareUpstream starts an SSH server that accepts any public key, so a connecting client
// proceeds to sign its userauth request. It returns the listen address and a channel delivering
// the accepted connection so a test can assert the client closes it.
func newBareUpstream(t *testing.T) (string, <-chan net.Conn) {
	t.Helper()

	config := &ssh.ServerConfig{
		PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) {
			return &ssh.Permissions{}, nil
		},
	}
	config.AddHostKey(testSigner(t))

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	t.Cleanup(func() { _ = listener.Close() })

	conn := make(chan net.Conn, 1)

	go func() {
		accepted, err := listener.Accept()
		if err != nil {
			return
		}

		conn <- accepted

		_, _, _, _ = ssh.NewServerConn(accepted, config)
	}()

	return listener.Addr().String(), conn
}

// newStalledUpstream starts a TCP server that accepts one connection and never speaks SSH, so a
// client's handshake with it blocks. It returns the listen address and a channel delivering the
// accepted connection so a test can assert the client closes it.
func newStalledUpstream(t *testing.T) (string, <-chan net.Conn) {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	t.Cleanup(func() { _ = listener.Close() })

	conn := make(chan net.Conn, 1)

	go func() {
		accepted, err := listener.Accept()
		if err != nil {
			return
		}

		t.Cleanup(func() { _ = accepted.Close() })

		conn <- accepted
	}()

	return listener.Addr().String(), conn
}

// closedPort reserves a loopback address and closes its listener, so connecting to it is
// refused immediately.
func closedPort(t *testing.T) string {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	addr := listener.Addr().String()
	require.NoError(t, listener.Close())

	return addr
}

// newDeadVaultCA returns a vaultCA whose client points at a closed port with retries disabled,
// so its publicKey and sign calls fail fast.
func newDeadVaultCA(t *testing.T) *vaultCA {
	t.Helper()

	client, err := vaultapi.NewClient(vaultapi.DefaultConfig())
	require.NoError(t, err)
	require.NoError(t, client.SetAddress("http://"+closedPort(t)))
	client.SetMaxRetries(0)

	return &vaultCA{client: client, mount: "ssh", role: "test"}
}

// waitErr returns the error delivered on done, failing the test if none arrives within
// testTimeout.
func waitErr(t *testing.T, done <-chan error) error {
	t.Helper()

	select {
	case err := <-done:
		return err
	case <-time.After(testTimeout):
		t.Fatal("timed out waiting for a result")

		return nil
	}
}

// assertNetConnClosed fails the test unless conn drains to close (EOF or reset) within
// testTimeout.
func assertNetConnClosed(t *testing.T, conn net.Conn) {
	t.Helper()

	// Setting a deadline on an already-closed connection fails with net.ErrClosed, which is
	// itself proof of closure.
	if err := conn.SetReadDeadline(time.Now().Add(testTimeout)); errors.Is(err, net.ErrClosed) {
		return
	}

	_, err := io.Copy(io.Discard, conn)
	assert.NotErrorIs(t, err, os.ErrDeadlineExceeded, "connection was not closed")
}

// connCount returns the number of connections the proxy is currently tracking.
func connCount(sshProxy *Proxy) int {
	sshProxy.mu.Lock()
	defer sshProxy.mu.Unlock()

	return len(sshProxy.connsMap)
}
