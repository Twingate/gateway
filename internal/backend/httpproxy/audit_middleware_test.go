// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package httpproxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json/v2"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"

	"gateway/internal/config"
	"gateway/internal/frontend"
	"gateway/internal/logging"
	"gateway/internal/token"
)

// Mock implementation of http.ResponseWriter that satisfies http.Hijacker.
type responseRecorder struct {
	httptest.ResponseRecorder
}

func (r *responseRecorder) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	return nil, nil, nil
}

func TestLoggerFromContext(t *testing.T) {
	t.Run("Returns logger from context", func(t *testing.T) {
		expected := logging.NewNop()
		ctx := context.WithValue(t.Context(), LoggerKey{}, expected)

		actual := LoggerFromContext(ctx)
		assert.Equal(t, expected, actual)
	})

	t.Run("Panics when logger is not in context", func(t *testing.T) {
		assert.Panics(t, func() {
			LoggerFromContext(t.Context())
		})
	})
}

func TestAuditMiddleware(t *testing.T) {
	user := map[string]any{"id": "user-id-1", "username": "user@acme.com", "groups": []any{"OnCall", "Engineering"}}
	device := map[string]any{"id": ""}
	resource := map[string]any{"id": "", "type": "", "address": ""}

	logLine := func(category string, httpFields, fields map[string]any) map[string]any {
		httpObject := map[string]any{"method": "GET", "url": "/api", "proto": "HTTP/1.1"}
		maps.Copy(httpObject, httpFields)

		line := map[string]any{
			"category": category,
			"conn_id":  "conn-id-1",
			"user":     user,
			"device":   device,
			"resource": resource,
			"http":     httpObject,
		}
		maps.Copy(line, fields)

		return line
	}

	requestLine := func(fields map[string]any) map[string]any {
		headers := map[string]any{
			"Kubectl-Command":     []any{"kubectl exec"},
			"Authorization":       []any{"REDACTED"},
			"Proxy-Authorization": []any{"REDACTED"},
			"Cookie":              []any{"REDACTED"},
		}
		line := logLine(
			"audit",
			map[string]any{"headers": headers},
			map[string]any{"event": "http.request", "version": "1"},
		)
		maps.Copy(line, fields)

		return line
	}

	responseLine := func(statusCode int, fields map[string]any) map[string]any {
		headers := map[string]any{"Audit-Id": []any{"audit-id-1"}, "Set-Cookie": []any{"REDACTED"}}
		line := logLine(
			"audit",
			map[string]any{"headers": headers, "status_code": float64(statusCode)},
			map[string]any{"event": "http.response", "version": "1"},
		)
		maps.Copy(line, fields)

		return line
	}

	internalError := map[string]any{"error": "internal_error"}
	abortedError := map[string]any{"error": "aborted"}

	tests := []struct {
		name    string
		handler http.Handler
		want    []map[string]any
	}{
		{
			name: "Normal handler",
			handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				w.WriteHeader(http.StatusAccepted)
				_, _ = w.Write([]byte("Accepted"))
			}),
			want: []map[string]any{requestLine(nil), responseLine(http.StatusAccepted, nil)},
		},
		{
			name: "Handler without explicitly setting response header",
			handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("Response"))
			}),
			want: []map[string]any{requestLine(nil), responseLine(http.StatusOK, nil)},
		},
		{
			name:    "Handler writing nothing",
			handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}),
			want:    []map[string]any{requestLine(nil), responseLine(http.StatusOK, nil)},
		},
		{
			name: "Handler being hijacked",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = recordUpgradeHeaders(
					&http.Response{StatusCode: http.StatusSwitchingProtocols, Header: w.Header(), Request: r},
				)

				hijacker, _ := w.(http.Hijacker)
				_, _, _ = hijacker.Hijack()

				LoggerFromContext(r.Context()).Session.Info("", zap.Int("asciicast_sequence_num", 1))
			}),
			want: []map[string]any{
				requestLine(nil),
				responseLine(http.StatusSwitchingProtocols, nil),
				logLine("session_recording", nil, map[string]any{"asciicast_sequence_num": float64(1), "version": "1"}),
			},
		},
		{
			name: "Handler panics after being hijacked",
			handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				_ = recordUpgradeHeaders(
					&http.Response{StatusCode: http.StatusSwitchingProtocols, Header: w.Header(), Request: r},
				)

				hijacker, _ := w.(http.Hijacker)
				_, _, _ = hijacker.Hijack()

				panic("Something went wrong!")
			}),
			want: []map[string]any{
				requestLine(nil),
				responseLine(http.StatusSwitchingProtocols, nil),
				logLine(
					"audit",
					nil,
					map[string]any{"event": "http.disconnect", "version": "1", "error": "internal_error"},
				),
			},
		},
		{
			name: "Handler panics with http.ErrAbortHandler",
			handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("Streaming..."))

				panic(http.ErrAbortHandler)
			}),
			want: []map[string]any{requestLine(nil), responseLine(http.StatusOK, abortedError)},
		},
		{
			name: "Handler panics with http.ErrAbortHandler before the response starts",
			handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				panic(http.ErrAbortHandler)
			}),
			want: []map[string]any{
				requestLine(nil),
				logLine("audit", nil, map[string]any{"event": "http.response", "version": "1", "error": "aborted"}),
			},
		},
		{
			name: "Handler panics before the response starts",
			handler: http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				panic("Something went wrong!")
			}),
			want: []map[string]any{
				requestLine(nil),
				logLine(
					"audit",
					nil,
					map[string]any{"event": "http.response", "version": "1", "error": "internal_error"},
				),
			},
		},
		{
			name: "Handler panics after the response starts",
			handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte("Streaming..."))

				panic("Something went wrong!")
			}),
			want: []map[string]any{requestLine(nil), responseLine(http.StatusOK, internalError)},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reader, writer, err := os.Pipe()
			require.NoError(t, err)

			stdout := os.Stdout
			os.Stdout = writer

			t.Cleanup(func() {
				os.Stdout = stdout
				_ = writer.Close()
				_ = reader.Close()
			})

			output := config.LogOutputConfig{Stdout: &config.LogStandardOutputConfig{}}

			logger, err := logging.New(config.LogConfig{
				Audit:            config.LogAuditConfig{Output: output},
				SessionRecording: config.SessionRecordingConfig{Output: output},
			})
			require.NoError(t, err)

			claims := &token.GATClaims{
				User: token.User{
					ID:       "user-id-1",
					Username: "user@acme.com",
					Groups:   []string{"OnCall", "Engineering"},
				},
			}
			conn := &frontend.ProxyConn{ID: "conn-id-1", Claims: claims}
			ctx := context.WithValue(t.Context(), ConnContextKey{}, conn)
			request := httptest.NewRequestWithContext(ctx, "GET", "/api", nil)
			request.Header.Set("Kubectl-Command", "kubectl exec")
			request.Header.Set("Authorization", "Bearer client-token")
			request.Header.Set("Proxy-Authorization", "Basic cHJveHk6c2VjcmV0")
			request.Header.Set("Cookie", "session=client-session")

			recorder := &responseRecorder{ResponseRecorder: *httptest.NewRecorder()}
			recorder.Header().Set("Audit-Id", "audit-id-1")
			recorder.Header().Add("Set-Cookie", "session=upstream-session; HttpOnly")
			recorder.Header().Add("Set-Cookie", "csrf=upstream-csrf")

			func() {
				defer func() {
					// Recover if handler panics
					_ = recover()
				}()

				auditMiddleware(auditMiddlewareConfig{
					next:   tt.handler,
					logger: logger,
				}).ServeHTTP(recorder, request)
			}()

			require.NoError(t, writer.Close())

			content, err := io.ReadAll(reader)
			require.NoError(t, err)

			var (
				got []map[string]any
				ids []any
			)

			for line := range bytes.Lines(content) {
				var fields map[string]any

				// encoding/json/v2 rejects a key that appears twice in a line.
				require.NoError(t, json.Unmarshal(line, &fields))

				httpObject, ok := fields["http"].(map[string]any)
				require.True(t, ok)

				if fields["event"] == "http.response" {
					assert.IsType(t, float64(0), httpObject["duration_ms"])
				}

				ids = append(ids, httpObject["id"])

				delete(fields, "ts")
				delete(httpObject, "id")
				delete(httpObject, "duration_ms")

				got = append(got, fields)
			}

			assert.Equal(t, tt.want, got)
			assert.NotEmpty(t, ids[0])
			assert.Equal(t, slices.Repeat(ids[:1], len(ids)), ids, "every line of a request carries the same http.id")
		})
	}
}

func TestAuditMiddleware_ClientHangUp(t *testing.T) {
	core, logs := observer.New(zap.InfoLevel)
	logger := logging.Logger{System: zap.NewNop(), Audit: zap.New(core), Session: zap.NewNop()}

	conn := &frontend.ProxyConn{ID: "conn-id-1", Claims: &token.GATClaims{}}
	ctx, cancel := context.WithCancel(context.WithValue(t.Context(), ConnContextKey{}, conn))
	request := httptest.NewRequestWithContext(ctx, http.MethodGet, "/api", nil)

	handler := auditMiddleware(auditMiddlewareConfig{
		next: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("Streaming..."))

			cancel()
			panic(http.ErrAbortHandler)
		}),
		logger: logger,
	})

	assert.PanicsWithValue(t, http.ErrAbortHandler, func() {
		handler.ServeHTTP(httptest.NewRecorder(), request)
	})

	responseLogs := logs.FilterMessage("http.response").All()
	require.Len(t, responseLogs, 1)
	assert.NotContains(t, responseLogs[0].ContextMap(), "error")
}
