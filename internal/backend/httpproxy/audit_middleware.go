// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package httpproxy

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.uber.org/zap"

	"gateway/internal/logging"
)

var (
	errFailedToHijack = errors.New("failed to hijack")
)

// Audit log field names.
const (
	fieldHTTP       = "http"
	fieldID         = "id"
	fieldMethod     = "method"
	fieldURL        = "url"
	fieldProto      = "proto"
	fieldDurationMS = "duration_ms"
	fieldHeaders    = "headers"
	fieldStatusCode = "status_code"
	fieldTrailers   = "trailers"
	fieldError      = "error"
)

type responseWriter struct {
	http.ResponseWriter

	headerWritten bool
	hijacked      bool
	statusCode    int
	headers       http.Header
	onHijack      func()
}

func (rw *responseWriter) WriteHeader(code int) {
	rw.headerWritten = true
	rw.statusCode = code
	rw.headers = rw.Header().Clone()
	rw.ResponseWriter.WriteHeader(code)
}

func (rw *responseWriter) Write(p []byte) (int, error) {
	if !rw.headerWritten {
		// Mirror ResponseWriter.Write behavior by setting 200 status code
		// if no header has been written yet.
		rw.WriteHeader(http.StatusOK)
	}

	return rw.ResponseWriter.Write(p)
}

func (rw *responseWriter) Flush() {
	if flusher, ok := rw.ResponseWriter.(http.Flusher); ok {
		flusher.Flush()
	}
}

func (rw *responseWriter) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	if hijacker, ok := rw.ResponseWriter.(http.Hijacker); ok {
		conn, brw, err := hijacker.Hijack()
		if err == nil {
			// If the connection is hijacked, the caller will write the response headers and body.
			// We assume it would happen successfully and set the status code to 101.
			rw.headerWritten = true
			rw.hijacked = true
			rw.statusCode = http.StatusSwitchingProtocols
			rw.onHijack()
		}

		return conn, brw, err
	}

	return nil, nil, errFailedToHijack
}

// trailers returns the trailers set on the response, declared in the Trailer header or with
// http.TrailerPrefix.
func (rw *responseWriter) trailers() http.Header {
	trailers := http.Header{}

	// net/http fixes the names declared in the Trailer header when the header is written, so the
	// declaration is read from the written header and the values from the live one.
	for _, names := range rw.headers.Values("Trailer") {
		for name := range strings.SplitSeq(names, ",") {
			name = http.CanonicalHeaderKey(strings.TrimSpace(name))
			if values, ok := rw.Header()[name]; ok {
				trailers[name] = values
			}
		}
	}

	// Keys with http.TrailerPrefix are sent as trailers without a declaration. ReverseProxy uses
	// them for trailers the upstream did not announce.
	for key, values := range rw.Header() {
		if name, ok := strings.CutPrefix(key, http.TrailerPrefix); ok {
			trailers[http.CanonicalHeaderKey(name)] = values
		}
	}

	return trailers
}

// Compile-time checks that responseWriter implements http.Flusher and http.Hijacker.
var _ http.Flusher = &responseWriter{}  // Support HTTP streaming
var _ http.Hijacker = &responseWriter{} // Support WebSocket streaming

type LoggerKey struct{}

func LoggerFromContext(ctx context.Context) logging.Logger {
	logger, ok := ctx.Value(LoggerKey{}).(logging.Logger)
	if !ok {
		panic("logger not found in context: caller must use httpproxy server")
	}

	return logger
}

type responseWriterKey struct{}

// recordUpgradeHeaders keeps a 101's headers for the audit log: ReverseProxy hijacks before it copies
// them to the writer.
func recordUpgradeHeaders(res *http.Response) error {
	if res.StatusCode == http.StatusSwitchingProtocols {
		if rw, ok := res.Request.Context().Value(responseWriterKey{}).(*responseWriter); ok {
			rw.headers = res.Header
		}
	}

	return nil
}

type auditMiddlewareConfig struct {
	next   http.Handler
	logger logging.Logger
}

func auditMiddleware(config auditMiddlewareConfig) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		conn := ProxyConnFromContext(r.Context())
		connFields := logging.ConnFields(conn.ID, conn.Claims)
		httpFields := []zap.Field{
			zap.String(fieldID, uuid.New().String()),
			zap.String(fieldMethod, r.Method),
			zap.String(fieldURL, r.URL.String()),
			zap.String(fieldProto, r.Proto),
		}

		logger := config.logger
		logger.Audit = logger.Audit.With(connFields...)
		// Session recordings share the request ID and connection fields with the audit log, so a
		// recording can be tied back to the request and user that started it.
		logger.Session = logger.Session.With(connFields...).With(zap.Dict(fieldHTTP, httpFields...))

		logger.Audit.Info("http.request", requestFields(httpFields, r))

		rw := &responseWriter{ResponseWriter: w}
		rw.onHijack = func() {
			logger.Audit.Info("http.response", responseFields(httpFields, start, rw))
		}

		defer func() {
			recovered := recover()

			aborted := recovered == http.ErrAbortHandler //nolint:err113,errorlint
			failed := recovered != nil && !aborted

			switch {
			case rw.hijacked && failed:
				// The status 101 line was written at the hijack, so the failure needs its own event.
				logger.Audit.Error(
					"http.disconnect",
					zap.Dict(fieldHTTP, httpFields...),
					zap.String(fieldError, "internal_error"),
				)
			case rw.hijacked:
				// The status 101 line is written at the hijack.
			case failed:
				logger.Audit.Error(
					"http.response",
					responseFields(httpFields, start, rw),
					zap.String(fieldError, "internal_error"),
				)
			case aborted:
				// The response ended early: the upstream failed, or the client closed the connection.
				logger.Audit.Error(
					"http.response",
					responseFields(httpFields, start, rw),
					zap.String(fieldError, "aborted"),
				)
			default:
				if !rw.headerWritten {
					// net/http sends a 200 for a handler that returns without writing a header.
					rw.statusCode, rw.headers = http.StatusOK, rw.Header()
				}

				logger.Audit.Info("http.response", responseFields(httpFields, start, rw))
			}

			if recovered != nil {
				// Re-panic to let others handle it
				panic(recovered)
			}
		}()

		ctx := context.WithValue(r.Context(), LoggerKey{}, logger)
		ctx = context.WithValue(ctx, responseWriterKey{}, rw)
		config.next.ServeHTTP(rw, r.WithContext(ctx))
	})
}

func requestFields(httpFields []zap.Field, r *http.Request) zap.Field {
	return zap.Dict(fieldHTTP, slices.Concat(httpFields, []zap.Field{
		zap.Any(fieldHeaders, redactCredentialHeaders(r.Header)),
	})...)
}

func responseFields(httpFields []zap.Field, start time.Time, rw *responseWriter) zap.Field {
	fields := slices.Concat(httpFields, []zap.Field{zap.Int64(fieldDurationMS, time.Since(start).Milliseconds())})

	// No status code means the handler stopped before a response was sent.
	if rw.statusCode != 0 {
		fields = append(fields,
			zap.Any(fieldHeaders, redactCredentialHeaders(rw.headers)),
			zap.Int(fieldStatusCode, rw.statusCode),
		)

		// Trailers are response metadata like the headers, and some protocols report the outcome
		// in them: gRPC, for example, sends the call's status in the grpc-status trailer.
		if trailers := rw.trailers(); len(trailers) > 0 {
			fields = append(fields, zap.Any(fieldTrailers, redactCredentialHeaders(trailers)))
		}
	}

	return zap.Dict(fieldHTTP, fields...)
}

const redactedHeaderValue = "REDACTED"

var credentialHeaders = map[string]struct{}{
	"Authorization":       {},
	"Proxy-Authorization": {},
	"Cookie":              {},
	"Set-Cookie":          {},
}

func redactCredentialHeaders(headers http.Header) http.Header {
	redacted := headers.Clone()

	for name := range redacted {
		if _, ok := credentialHeaders[http.CanonicalHeaderKey(name)]; ok {
			redacted[name] = []string{redactedHeaderValue}
		}
	}

	return redacted
}
