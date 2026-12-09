// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package integration

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
	"k8s.io/apimachinery/pkg/util/wait"

	gatewayconfig "gateway/internal/config"
	"gateway/internal/proxy"
	"gateway/internal/token"
	"gateway/test/data"
	"gateway/test/integration/testutil"
)

const sshUsername = "admin"

type sshTestEnv struct {
	containerID string
	user        *testutil.SSHUser
	logs        *observer.ObservedLogs
}

func setupSSHGateway(
	t *testing.T,
	user *token.User,
	sshCAConfig gatewayconfig.SSHCAConfig,
) *sshTestEnv {
	t.Helper()

	containerID, sshServerPort := testutil.SetupSSHServer(t, sshUsername)
	sshServerAddress := fmt.Sprintf("127.0.0.1:%d", sshServerPort)

	config := gatewayconfig.Config{
		Twingate: gatewayconfig.TwingateConfig{
			Network: network,
			Host:    host,
		},
		MetricsPort: 0,
		TLS: gatewayconfig.TLSConfig{
			Certificates: &gatewayconfig.TLSCertificateSources{
				Files: []gatewayconfig.TLSCertificateFileKeyPair{
					{
						CertificateFile: "../data/proxy/tls.crt",
						PrivateKeyFile:  "../data/proxy/tls.key",
					},
				},
			},
		},
		SSH: &gatewayconfig.SSHConfig{
			Gateway: gatewayconfig.SSHGatewayConfig{
				Username: sshUsername,
			},
			CA: sshCAConfig,
		},
	}

	logger, logs := testutil.NewObservedLogger()

	p, err := proxy.NewProxy(&config, prometheus.NewRegistry(), logger)
	require.NoError(t, err, "failed to create proxy")

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "failed to listen")

	go func() {
		err := p.Start(listener)
		t.Logf("Failed to start Gateway: %v", err)
	}()

	gatewayAddress := listener.Addr().String()
	testutil.GatewayHealthCheck(t, gatewayAddress)

	knownHostsFile := filepath.Join(t.TempDir(), "known_hosts")
	line := "@cert-authority * " + string(data.SSHCAPublicKey)
	require.NoError(t, os.WriteFile(knownHostsFile, []byte(line), 0600))

	sshUser, err := testutil.NewSSHUser(
		user,
		gatewayAddress,
		sshServerAddress,
		controllerURL,
		knownHostsFile,
	)
	require.NoError(t, err, "failed to create SSH user")

	t.Cleanup(func() { sshUser.Close() })

	return &sshTestEnv{
		containerID: containerID,
		user:        sshUser,
		logs:        logs,
	}
}

// TestSSH tests the following properties:
// - User can execute commands via SSH through the gateway
// - Session recording (asciicast) is properly generated
// - User can copy file from remote server to host.
func TestSSH(t *testing.T) {
	t.Parallel()

	env := setupSSHGateway(t, &token.User{
		ID:       "user-ssh-1",
		Username: "alex@acme.com",
		Groups:   []string{"OnCall", "Engineering"},
	}, gatewayconfig.SSHCAConfig{
		Local: &gatewayconfig.SSHCALocalConfig{
			PrivateKeyFile: "../data/ssh/ca/ca",
		},
	})

	// Test `ssh 127.0.0.1 -l admin -p 2222 "whoami"`
	output, err := env.user.SSH.Command("whoami")
	require.NoError(t, err, "failed to execute 'whoami' command")

	assert.Equalf(t, sshUsername+"\n", string(output), "whoami should return '%s'", sshUsername)

	// Wait for logs to be flushed
	time.Sleep(100 * time.Millisecond)

	expectedUser := map[string]any{
		"id":       "user-ssh-1",
		"username": "alex@acme.com",
		"groups":   []any{"OnCall", "Engineering"},
	}
	testutil.AssertLogsForSSHChannelRequests(t, env.logs, expectedUser, []testutil.SSHChannelRequestLog{
		{Level: zap.InfoLevel, Request: map[string]any{
			"type": "exec", "command": "whoami", "source": "downstream", "target": "upstream", "accepted": true,
		}},
		{Level: zap.DebugLevel, Request: map[string]any{
			"type": "exit-status", "source": "upstream", "target": "downstream",
		}},
	})

	// Clear existing logs
	env.logs.TakeAll()

	// #nosec G204 -- inputs are from trusted operator configuration
	_, err = testutil.RunCommand(
		exec.Command("docker", "exec", env.containerID, "sh", "-c", "echo 'test file copy' > /tmp/test.txt"),
	)
	require.NoError(t, err, "failed to create test file in docker container")

	// Test `scp -P 2222 admin@127.0.0.1:/tmp/test.txt /tmp/dir/test.txt`
	tmpFile := filepath.Join(t.TempDir(), "test.txt")
	_, err = env.user.SSH.CopyFileToHost("/tmp/test.txt", tmpFile)
	require.NoError(t, err, "failed to copy '/tmp/test.txt' file locally")

	// #nosec G304 -- file paths are from trusted operator configuration
	fileContent, err := os.ReadFile(tmpFile)
	require.NoErrorf(t, err, "failed to read file %s", tmpFile)

	assert.Equal(t, "test file copy\n", string(fileContent))

	// Wait for logs to be flushed
	time.Sleep(100 * time.Millisecond)

	testutil.AssertLogsForSSHChannelRequests(t, env.logs, expectedUser, []testutil.SSHChannelRequestLog{
		{Level: zap.InfoLevel, Request: map[string]any{
			"type": "subsystem", "name": "sftp", "source": "downstream", "target": "upstream", "accepted": true,
		}},
		{Level: zap.DebugLevel, Request: map[string]any{
			"type": "exit-status", "source": "upstream", "target": "downstream",
		}},
	})

	// The gateway presents only its CA-signed host certificate, so a client that accepts
	// only the plain ECDSA P-384 host key algorithm cannot negotiate a host key.
	_, err = env.user.SSH.Command("-o", "HostKeyAlgorithms=ecdsa-sha2-nistp384", "whoami")
	require.Error(t, err, "connection should fail when only the plain host key algorithm is offered")
	assert.Contains(
		t, err.Error(), "no matching host key type found. Their offer: ecdsa-sha2-nistp384-cert-v01@openssh.com",
	)
}

// TestSSHVault tests SSH proxying through the gateway using Vault as the CA backend.
func TestSSHVault(t *testing.T) {
	t.Parallel()

	vaultContainerID, vaultPort := testutil.SetupVaultSSHCA(t)
	vaultAddress := fmt.Sprintf("http://127.0.0.1:%d", vaultPort)

	tests := []struct {
		name      string
		authSetup func(t *testing.T) gatewayconfig.VaultAuthConfig
	}{
		{
			name: "token",
			authSetup: func(t *testing.T) gatewayconfig.VaultAuthConfig {
				t.Helper()

				return gatewayconfig.VaultAuthConfig{
					Token: testutil.SetupVaultToken(t, vaultContainerID),
				}
			},
		},
		{
			name: "approle",
			authSetup: func(t *testing.T) gatewayconfig.VaultAuthConfig {
				t.Helper()

				roleID, secretID := testutil.SetupVaultAppRole(t, vaultContainerID)

				return gatewayconfig.VaultAuthConfig{
					AppRole: &gatewayconfig.VaultAppRoleConfig{
						RoleID:   roleID,
						SecretID: secretID,
					},
				}
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			auth := tt.authSetup(t)
			env := setupSSHGateway(t, &token.User{
				ID:       "user-ssh-1",
				Username: "alex@acme.com",
				Groups:   []string{"OnCall", "Engineering"},
			}, gatewayconfig.SSHCAConfig{
				Vault: &gatewayconfig.SSHCAVaultConfig{
					Address: vaultAddress,
					Auth:    auth,
					Mount:   "ssh",
					Role:    "gateway-signer",
				},
			})

			// Test `ssh 127.0.0.1 -l admin -p 2222 "whoami"`
			output, err := env.user.SSH.Command("whoami")
			require.NoError(t, err, "failed to execute 'whoami' command")

			assert.Equalf(t, sshUsername+"\n", string(output), "whoami should return '%s'", sshUsername)
		})
	}
}

// TestSSHLocalPortForwarding tests that local port forwarding (-L) works through the gateway.
// This exercises the direct-tcpip channel forwarding in conn_pair.go.
func TestSSHLocalPortForwarding(t *testing.T) {
	t.Parallel()

	const echoServerPort = 8888

	env := setupSSHGateway(t, &token.User{
		ID:       "user-ssh-local-fwd",
		Username: "alex@acme.com",
		Groups:   []string{"Engineering"},
	}, gatewayconfig.SSHCAConfig{
		Local: &gatewayconfig.SSHCALocalConfig{
			PrivateKeyFile: "../data/ssh/ca/ca",
		},
	})

	testutil.SetupRemoteEchoServer(t, env.containerID, echoServerPort)

	conn := dialViaLocalPortForward(t, env.user.SSH, echoServerPort)
	defer conn.Close()

	// Send data through the tunnel and verify the echo server echoes it back
	testData := "hello local port forwarding\n"

	_, err := conn.Write([]byte(testData))
	require.NoError(t, err, "failed to write to forwarded port")

	require.NoError(t, conn.(*net.TCPConn).CloseWrite())

	response, err := io.ReadAll(conn)
	require.NoError(t, err, "failed to read from forwarded port")

	assert.Equal(t, testData, string(response))

	// Assert audit logs for local port forwarding
	expectedUser := map[string]any{
		"id":       "user-ssh-local-fwd",
		"username": "alex@acme.com",
		"groups":   []any{"Engineering"},
	}
	expectedChannel := map[string]any{
		"type":   "direct-tcpip",
		"source": "downstream",
		"target": "upstream",
	}
	testutil.AssertLogsForSSHChannel(t, env.logs, expectedUser, expectedChannel)
}

// dialViaLocalPortForward starts ssh -L from a free local TCP port to remotePort on the upstream and
// returns a connection to that local port.
func dialViaLocalPortForward(t *testing.T, client *testutil.SSH, remotePort int) net.Conn {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "failed to reserve local port")

	localAddress := listener.Addr().String()
	localPort := listener.Addr().(*net.TCPAddr).Port

	// The port is unreserved until ssh binds it. If another listener takes it first, ssh exits on
	// ExitOnForwardFailure and the echo assertion fails, so the test cannot pass against that listener.
	require.NoError(t, listener.Close(), "failed to release local port")

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)

	var sshStderr bytes.Buffer

	cmd := client.LocalPortForward(ctx, localPort, "127.0.0.1", remotePort)
	cmd.Stderr = &sshStderr

	require.NoError(t, cmd.Start(), "failed to start SSH local port forwarding")

	t.Cleanup(func() {
		cancel()

		_ = cmd.Wait()

		if sshStderr.Len() > 0 {
			t.Logf("SSH local port forward stderr: %s", sshStderr.String())
		}
	})

	// Wait for the tunnel to be established by polling the forwarded port
	var conn net.Conn

	err = wait.PollUntilContextTimeout(
		ctx,
		500*time.Millisecond,
		10*time.Second,
		true,
		func(_ context.Context) (bool, error) {
			var dialErr error

			conn, dialErr = net.DialTimeout("tcp", localAddress, time.Second)

			return dialErr == nil, nil
		},
	)
	require.NoError(t, err, "failed to connect to local forwarded port")

	return conn
}

// TestSSHRemotePortForwarding tests that remote port forwarding (-R) works through the gateway.
// This exercises the tcpip-forward global request and forwarded-tcpip channel forwarding in conn_pair.go.
func TestSSHRemotePortForwarding(t *testing.T) {
	t.Parallel()

	const remotePort = 9999

	env := setupSSHGateway(t, &token.User{
		ID:       "user-ssh-remote-fwd",
		Username: "alex@acme.com",
		Groups:   []string{"Engineering"},
	}, gatewayconfig.SSHCAConfig{
		Local: &gatewayconfig.SSHCALocalConfig{
			PrivateKeyFile: "../data/ssh/ca/ca",
		},
	})

	localEchoPort := testutil.SetupLocalEchoServer(t)

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	defer cancel()

	var sshStderr bytes.Buffer

	cmd := env.user.SSH.RemotePortForward(ctx, remotePort, "127.0.0.1", localEchoPort)
	cmd.Stderr = &sshStderr

	require.NoError(t, cmd.Start(), "failed to start SSH remote port forwarding")

	t.Cleanup(func() {
		cancel()

		_ = cmd.Wait()

		if sshStderr.Len() > 0 {
			t.Logf("SSH remote port forward stderr: %s", sshStderr.String())
		}
	})

	// Wait for the remote tunnel to be established by polling from inside the container
	var output []byte

	err := wait.PollUntilContextTimeout(
		ctx,
		500*time.Millisecond,
		10*time.Second,
		true,
		func(_ context.Context) (bool, error) {
			var cmdErr error

			output, cmdErr = testutil.RunCommand(
				exec.Command( // #nosec G204 -- inputs are from trusted operator configuration
					"docker", "exec", env.containerID, "sh", "-c",
					fmt.Sprintf("echo 'hello remote port forwarding' | nc -w 2 127.0.0.1 %d", remotePort),
				),
			)
			if cmdErr != nil {
				return false, nil //nolint:nilerr
			}

			return true, nil
		},
	)
	require.NoError(t, err, "failed to connect to remote forwarded port from container")

	assert.Equal(t, "hello remote port forwarding\n", string(output))

	// Assert audit logs for remote port forwarding
	expectedUser := map[string]any{
		"id":       "user-ssh-remote-fwd",
		"username": "alex@acme.com",
		"groups":   []any{"Engineering"},
	}
	expectedGlobalRequest := map[string]any{
		"type":   "tcpip-forward",
		"source": "downstream",
		"target": "upstream",
	}
	testutil.AssertLogsForSSHGlobalRequest(t, env.logs, expectedUser, expectedGlobalRequest)

	expectedChannel := map[string]any{
		"type":   "forwarded-tcpip",
		"source": "upstream",
		"target": "downstream",
	}
	testutil.AssertLogsForSSHChannel(t, env.logs, expectedUser, expectedChannel)
}
