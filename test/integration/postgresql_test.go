// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package integration

import (
	"bytes"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	gatewayconfig "gateway/internal/config"
	"gateway/internal/logging"
	"gateway/internal/proxy"
	"gateway/internal/token"
	"gateway/test/fake"
	"gateway/test/integration/testutil"
)

const postgreSQLCredential = "integration-test"

func TestPostgreSQL(t *testing.T) { //nolint:tparallel // subtests share one connection and assert on log offsets
	t.Parallel()

	_, serverPort := testutil.SetupPostgreSQLServer(t)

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
		PostgreSQL: &gatewayconfig.PostgreSQLConfig{
			Credentials: []gatewayconfig.PostgreSQLCredential{
				{Name: postgreSQLCredential, Password: testutil.PostgreSQLPassword},
			},
		},
		UpstreamTrustedCABundles: []gatewayconfig.UpstreamTrustedCABundle{{File: testutil.PostgreSQLCertificateFile}},
	}

	logger, logs := logging.NewObserved()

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

	auths := []token.Auth{{
		Type:     token.AuthTypePassword,
		User:     testutil.PostgreSQLUsername,
		Password: &token.PasswordAuth{Credential: postgreSQLCredential},
	}}

	expectedUser := map[string]any{
		"id":       "user-postgresql-1",
		"username": "alex@acme.com",
		"groups":   []any{"OnCall", "Engineering"},
	}

	for _, tt := range []struct {
		name    string
		tlsMode token.TLSClientMode
	}{
		{name: "plaintext", tlsMode: token.TLSClientModeNone},
		{name: "tls", tlsMode: token.TLSClientModeVerifyFull},
	} {
		t.Run(tt.name, func(t *testing.T) {
			user := testutil.NewPostgreSQLUser(
				&token.User{
					ID:       "user-postgresql-1",
					Username: "alex@acme.com",
					Groups:   []string{"OnCall", "Engineering"},
				},
				gatewayAddress,
				fmt.Sprintf("127.0.0.1:%d", serverPort),
				controllerURL,
				auths,
				fake.WithUpstreamTLSMode(tt.tlsMode),
			)

			t.Cleanup(func() { user.Close() })

			conn, err := pgx.Connect(
				t.Context(),
				fmt.Sprintf("postgres://client:unused@%s/%s", user.Address, testutil.PostgreSQLDatabase),
			)
			require.NoError(t, err, "failed to connect to PostgreSQL through the Gateway")

			t.Cleanup(func() { _ = conn.Close(t.Context()) })

			expectedSessionFields := map[string]any{
				"user":       testutil.PostgreSQLUsername,
				"database":   testutil.PostgreSQLDatabase,
				"process_id": conn.PgConn().PID(),
			}
			postgresqlField := zap.Dict("postgresql",
				zap.String("user", testutil.PostgreSQLUsername),
				zap.String("database", testutil.PostgreSQLDatabase),
				zap.Uint32("process_id", conn.PgConn().PID()),
			)

			require.Eventually(t, func() bool {
				return logs.FilterMessage("pg.connect").FilterField(postgresqlField).Len() == 1
			}, 5*time.Second, 10*time.Millisecond)

			t.Run("single statement query", func(t *testing.T) {
				const (
					query = "SELECT current_user, current_database(), ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()"
					// pgx names the statements it caches after a hash of their SQL.
					statementName = "stmtcache_56407bda974dc11bdff7bbcd045e9d693865d09f24a6b6e0"
				)

				seen := logs.Len()

				var (
					currentUser, currentDatabase string
					ssl                          bool
				)

				err := conn.QueryRow(t.Context(), query).Scan(&currentUser, &currentDatabase, &ssl)
				require.NoError(t, err)

				assert.Equal(t, testutil.PostgreSQLUsername, currentUser)
				assert.Equal(t, testutil.PostgreSQLDatabase, currentDatabase)
				assert.Equal(t, tt.tlsMode != token.TLSClientModeNone, ssl)

				testutil.AssertLogsForPostgreSQLSession(
					t,
					logs.All()[seen:],
					expectedUser,
					expectedSessionFields,
					[]testutil.PostgreSQLAuditLog{
						{Message: "pg.parse", Fields: map[string]any{"statement_name": statementName, "sql": query}},
						{Message: "pg.ready", Fields: map[string]any{}},
						{
							Message: "pg.bind",
							Fields: map[string]any{
								"statement_name": statementName,
								"portal_name":    "",
								"parameters":     []any{},
							},
						},
						{Message: "pg.execute", Fields: map[string]any{"portal_name": "", "max_rows": uint32(0)}},
						{Message: "pg.result", Fields: map[string]any{"command": "SELECT", "row_count": int64(1)}},
						{Message: "pg.ready", Fields: map[string]any{}},
					},
				)
			})

			t.Run("multiple statements query", func(t *testing.T) {
				const query = "BEGIN; SELECT 1; COMMIT"

				seen := logs.Len()

				_, err := conn.Exec(t.Context(), query)
				require.NoError(t, err)

				testutil.AssertLogsForPostgreSQLSession(
					t,
					logs.All()[seen:],
					expectedUser,
					expectedSessionFields,
					[]testutil.PostgreSQLAuditLog{
						{Message: "pg.query", Fields: map[string]any{"sql": query}},
						{Message: "pg.result", Fields: map[string]any{"command": "BEGIN"}},
						{Message: "pg.result", Fields: map[string]any{"command": "SELECT", "row_count": int64(1)}},
						{Message: "pg.result", Fields: map[string]any{"command": "COMMIT"}},
						{Message: "pg.ready", Fields: map[string]any{}},
					},
				)
			})

			t.Run("copy", func(t *testing.T) {
				seen := logs.Len()

				_, err := conn.Exec(t.Context(), "CREATE TEMPORARY TABLE items (id int, name text)")
				require.NoError(t, err)

				copied, err := conn.PgConn().
					CopyFrom(t.Context(), strings.NewReader("1\tone\n2\ttwo\n"), "COPY items FROM STDIN")
				require.NoError(t, err)
				assert.EqualValues(t, 2, copied.RowsAffected())

				var out bytes.Buffer

				_, err = conn.PgConn().CopyTo(t.Context(), &out, "COPY items TO STDOUT")
				require.NoError(t, err)
				assert.Equal(t, "1\tone\n2\ttwo\n", out.String())

				testutil.AssertLogsForPostgreSQLSession(
					t,
					logs.All()[seen:],
					expectedUser,
					expectedSessionFields,
					[]testutil.PostgreSQLAuditLog{
						{
							Message: "pg.query",
							Fields:  map[string]any{"sql": "CREATE TEMPORARY TABLE items (id int, name text)"},
						},
						{Message: "pg.result", Fields: map[string]any{"command": "CREATE TABLE"}},
						{Message: "pg.ready", Fields: map[string]any{}},
						{Message: "pg.query", Fields: map[string]any{"sql": "COPY items FROM STDIN"}},
						{Message: "pg.result", Fields: map[string]any{"command": "COPY", "row_count": int64(2)}},
						{Message: "pg.ready", Fields: map[string]any{}},
						{Message: "pg.query", Fields: map[string]any{"sql": "COPY items TO STDOUT"}},
						{Message: "pg.result", Fields: map[string]any{"command": "COPY", "row_count": int64(2)}},
						{Message: "pg.ready", Fields: map[string]any{}},
					},
				)
			})

			t.Run("cancel", func(t *testing.T) {
				const query = "SELECT pg_sleep(30)"

				seen := logs.Len()
				queryDone := make(chan error, 1)

				go func() {
					_, err := conn.Exec(t.Context(), query)
					queryDone <- err
				}()

				// PostgreSQL ignores a cancel that reaches an idle backend, so wait until the Gateway relays the query.
				require.Eventually(t, func() bool {
					return logs.FilterMessage("pg.query").Filter(func(entry observer.LoggedEntry) bool {
						fields, _ := entry.ContextMap()["postgresql"].(map[string]any)

						return fields["sql"] == query && fields["process_id"] == conn.PgConn().PID()
					}).Len() == 1
				}, 5*time.Second, 10*time.Millisecond)

				require.NoError(t, conn.PgConn().CancelRequest(t.Context()))

				var pgErr *pgconn.PgError

				select {
				case err := <-queryDone:
					require.ErrorAs(t, err, &pgErr)
					assert.Equal(t, "57014", pgErr.Code, "query_canceled")
				case <-time.After(10 * time.Second):
					t.Fatal("the query was not cancelled")
				}

				entries := logs.All()[seen:]

				testutil.AssertLogsForPostgreSQLSession(
					t,
					entries,
					expectedUser,
					expectedSessionFields,
					[]testutil.PostgreSQLAuditLog{
						{Message: "pg.query", Fields: map[string]any{"sql": query}},
						{Message: "pg.result", Fields: map[string]any{"error_code": "57014"}},
						{Message: "pg.ready", Fields: map[string]any{}},
					},
				)
				testutil.AssertLogsForPostgreSQLCancel(t, entries, expectedUser, conn.PgConn().PID())
			})

			require.NoError(t, conn.Close(t.Context()))

			require.Eventually(t, func() bool {
				return logs.FilterMessage("pg.disconnect").FilterField(postgresqlField).Len() == 1
			}, 5*time.Second, 10*time.Millisecond)
		})
	}
}

// rdsCABundleTransport intercepts requests to the RDS CA truststore and serves bundleFile instead,
// since floci signs its database certificates with its own root CA.
type rdsCABundleTransport struct {
	base       http.RoundTripper
	bundleFile string
}

func (r rdsCABundleTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	if req.URL.Host != "truststore.pki.rds.amazonaws.com" {
		return r.base.RoundTrip(req)
	}

	bundle, err := os.ReadFile(r.bundleFile)
	if err != nil {
		return nil, err
	}

	resp := httptest.NewRecorder()
	_, _ = resp.Write(bundle)

	return resp.Result(), nil
}

func TestPostgreSQL_AWSIAM(t *testing.T) {
	floci := testutil.SetupFlociServer(t)

	certificateFile, serverPort, resourceID := floci.SetupRDS(t)

	roleARN, accessKeyID, secretAccessKey := floci.SetupAssumeRole(t, resourceID)

	emptyFile := filepath.Join(t.TempDir(), "empty")
	require.NoError(t, os.WriteFile(emptyFile, nil, 0o600))

	// Makes the AWS SDK in the test process sign as the IAM user and send STS requests to floci, and
	// keeps the AWS profiles of the machine running the tests out of the default configuration.
	t.Setenv("AWS_CONFIG_FILE", emptyFile)
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", emptyFile)
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_ACCESS_KEY_ID", accessKeyID)
	t.Setenv("AWS_SECRET_ACCESS_KEY", secretAccessKey)
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_ENDPOINT_URL_STS", fmt.Sprintf("http://127.0.0.1:%d", floci.APIPort))

	defaultTransport := http.DefaultTransport
	http.DefaultTransport = rdsCABundleTransport{base: defaultTransport, bundleFile: certificateFile}

	t.Cleanup(func() { http.DefaultTransport = defaultTransport })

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
		PostgreSQL: &gatewayconfig.PostgreSQLConfig{},
	}

	logger, _ := logging.NewObserved()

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

	user := testutil.NewPostgreSQLUser(
		&token.User{ID: "user-postgresql-1", Username: "alex@acme.com", Groups: []string{"OnCall", "Engineering"}},
		gatewayAddress,
		fmt.Sprintf("127.0.0.1:%d", serverPort),
		controllerURL,
		[]token.Auth{{
			Type:   token.AuthTypeAWSIAM,
			User:   testutil.PostgreSQLUsername,
			AWSIAM: &token.AWSIAMAuth{Region: testutil.RDSRegion, AssumeRoleARN: roleARN},
		}},
		fake.WithUpstreamTLSMode(token.TLSClientModeVerifyFull),
	)

	t.Cleanup(func() { user.Close() })

	conn, err := pgx.Connect(
		t.Context(),
		fmt.Sprintf("postgres://client:unused@%s/%s", user.Address, testutil.PostgreSQLDatabase),
	)
	require.NoError(t, err, "failed to connect to PostgreSQL through the Gateway")

	t.Cleanup(func() { _ = conn.Close(t.Context()) })

	var currentUser string

	err = conn.QueryRow(t.Context(), "SELECT current_user").Scan(&currentUser)
	require.NoError(t, err)
	assert.Equal(t, testutil.PostgreSQLUsername, currentUser)

	require.NoError(t, conn.Close(t.Context()))
}
