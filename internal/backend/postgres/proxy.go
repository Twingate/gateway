// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package postgres

import (
	"context"
	"errors"
	"net"
	"sync"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"go.uber.org/zap"

	"gateway/internal/frontend"
	"gateway/internal/logging"
	"gateway/internal/metrics"
)

var errShuttingDown = errors.New("shutting down")

type Proxy struct {
	mu sync.Mutex

	// Map of all active PostgreSQL connections
	conns map[frontend.Conn]struct{}

	// Wait group for active PostgreSQL connections
	wg sync.WaitGroup

	config Config

	shuttingDown bool
}

func NewProxy(config Config) *Proxy {
	return &Proxy{
		conns:  make(map[frontend.Conn]struct{}),
		config: config,
	}
}

func (p *Proxy) Start(ctx context.Context, listener net.Listener) error {
	p.config.tlsManager.start(ctx)

	for {
		conn, err := listener.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				p.config.logger.System.Error("Failed to accept incoming connection", zap.Error(err))
			}

			break
		}

		go func() {
			defer closeOnPanic(p.config.logger.System, func() { _ = conn.Close() })

			err := p.serveConn(ctx, conn.(frontend.Conn))
			if err != nil {
				p.config.logger.System.Error("Failed to serve PostgreSQL connection", zap.Error(err))
			}
		}()
	}

	return nil
}

func (p *Proxy) Shutdown(_ context.Context) {
	p.mu.Lock()

	p.shuttingDown = true

	for conn := range p.conns {
		_ = conn.Close()
	}

	p.mu.Unlock()

	p.wg.Wait()
}

func (p *Proxy) serveConn(ctx context.Context, conn frontend.Conn) error {
	p.mu.Lock()

	if p.shuttingDown {
		p.mu.Unlock()

		_ = conn.Close()

		return errShuttingDown
	}

	p.wg.Add(1)
	defer p.wg.Done()

	p.conns[conn] = struct{}{}

	p.mu.Unlock()

	defer func() {
		p.mu.Lock()
		delete(p.conns, conn)
		p.mu.Unlock()
	}()

	logger := p.config.logger
	logger.Audit = logger.Audit.With(logging.ConnFields(conn.GetID(), conn.GATClaims())...)

	downstream := newDownstreamConn(conn)

	startup, cancel, err := downstream.handleStartupMessage()
	if err != nil {
		logger.System.Error("Failed to receive startup message", zap.Error(err))

		reason := "startup_failed"
		if errors.Is(err, errReplicationNotSupported) {
			reason = "replication_not_supported"
		}

		logger.Audit.Error("pg.connect", zap.String("error", reason))
		p.recordSessionError(ctx, metrics.DBOutcomeClientError)
		downstream.reject(err)

		return err
	}

	auth := conn.GATClaims().Resource.GatewayMetadata.Auths[0]

	tlsMode := conn.GATClaims().Resource.GatewayMetadata.Upstream.TLSMode
	upstream := newUpstream(conn.GetUpstreamAddress(), p.config.tlsManager.config(ctx, auth, tlsMode))

	if cancel != nil {
		err := upstream.forwardCancelRequest(ctx, cancel)
		if err != nil {
			logger.System.Error("Failed to forward the cancel request", zap.Error(err))

			reason := "cancel_failed"
			if errors.Is(err, errFailedToConnectUpstream) {
				reason = "unreachable_upstream"
			}

			logger.Audit.Error(
				"pg.cancel",
				zap.Dict(fieldPostgreSQL, zap.Uint32("process_id", cancel.ProcessID)),
				zap.String("error", reason),
			)

			// A failure caused by shutdown is not a failed cancel.
			if ctx.Err() == nil {
				p.config.metrics.RecordCancel(metrics.DBOutcomeFailure)
			}
		} else {
			logger.Audit.Info("pg.cancel", zap.Dict(fieldPostgreSQL, zap.Uint32("process_id", cancel.ProcessID)))
			p.config.metrics.RecordCancel(metrics.DBOutcomeSuccess)
		}

		_ = conn.Close()

		return err
	}

	if err := downstream.negotiateProtocolVersion(startup); err != nil {
		logger.System.Error("Failed to negotiate the protocol version", zap.Error(err))
		logger.Audit.Error("pg.connect", zap.String("error", "startup_failed"))
		p.recordSessionError(ctx, metrics.DBOutcomeClientError)
		downstream.reject(err)

		return err
	}

	provider, err := newCredentialProvider(conn.GetUpstreamAddress(), auth, p.config.passwords)
	if err != nil {
		logger.System.Error("Failed to get the database credential", zap.Error(err))
		logger.Audit.Error("pg.connect", zap.String("error", "credential_failed"))
		p.recordSessionError(ctx, metrics.DBOutcomeCredentialError)
		downstream.reject(errFailedToGetCredential)

		return errFailedToGetCredential
	}

	credentialStart := time.Now()

	cred, err := provider.get(ctx)
	if err != nil {
		logger.System.Error("Failed to get the database credential", zap.Error(err))
		logger.Audit.Error("pg.connect", zap.String("error", "credential_failed"))
		p.recordSessionError(ctx, metrics.DBOutcomeCredentialError)
		p.recordCredentialRetrievalError(ctx, string(auth.Type), time.Since(credentialStart))
		downstream.reject(errFailedToGetCredential)

		return errFailedToGetCredential
	}

	p.config.metrics.RecordCredentialRetrieval(string(auth.Type), metrics.DBOutcomeSuccess, time.Since(credentialStart))

	connectStart := time.Now()

	dbConn, err := upstream.connect(ctx, startup, cred)
	if err != nil {
		logger.System.Error("Failed to connect to the database", zap.Error(err))
		p.recordSessionError(ctx, metrics.DBOutcomeUpstreamConnectError)
		p.recordUpstreamConnectError(ctx, string(auth.Type), time.Since(connectStart))

		reason := "login_rejected"

		// A database error is relayed as is; anything else carries the upstream address and TLS detail.
		if _, ok := errors.AsType[*pgconn.PgError](err); !ok {
			err = errFailedToConnectUpstream
			reason = "unreachable_upstream"
		}

		logger.Audit.Error("pg.connect", zap.String("error", reason))
		downstream.reject(err)

		return err
	}

	p.config.metrics.RecordUpstreamConnect(string(auth.Type), metrics.DBOutcomeSuccess, time.Since(connectStart))

	defer func() { _ = dbConn.Conn.Close() }()

	if err := downstream.completeLogin(dbConn); err != nil {
		logger.System.Error("Failed to accept the PostgreSQL client", zap.Error(err))
		logger.Audit.Error("pg.connect", zap.String("error", "startup_failed"))
		p.recordSessionError(ctx, metrics.DBOutcomeClientError)
		downstream.reject(err)

		return err
	}

	p.config.metrics.RecordSession(metrics.DBOutcomeSuccess)

	sessionEnded := p.config.metrics.TrackActiveSession()
	defer sessionEnded()

	sessionFields := []zap.Field{
		zap.String("user", dbConn.Config.User),
		zap.String("database", dbConn.Config.Database),
		zap.Uint32("process_id", dbConn.PID),
	}
	postgresqlFields := zap.Dict(fieldPostgreSQL, sessionFields...)

	logger.Audit.Info("pg.connect", postgresqlFields)

	relay := newRelay(logger.System, downstream, dbConn, newAuditor(logger.Audit, sessionFields))

	err = relay.serve(ctx)
	if err != nil {
		logger.Audit.Error("pg.disconnect", postgresqlFields, zap.String("error", "relay_failed"))
	} else {
		logger.Audit.Info("pg.disconnect", postgresqlFields)
	}

	return err
}

// recordSessionError counts a session whose setup failed. A failure caused by shutdown is not counted.
func (p *Proxy) recordSessionError(ctx context.Context, outcome metrics.DBOutcome) {
	if ctx.Err() != nil {
		return
	}

	p.config.metrics.RecordSession(outcome)
}

// recordCredentialRetrievalError observes a failed credential retrieval. A failure caused by shutdown is not observed.
func (p *Proxy) recordCredentialRetrievalError(ctx context.Context, authType string, duration time.Duration) {
	if ctx.Err() != nil {
		return
	}

	p.config.metrics.RecordCredentialRetrieval(authType, metrics.DBOutcomeFailure, duration)
}

// recordUpstreamConnectError observes a failed upstream connect. A failure caused by shutdown is not observed.
func (p *Proxy) recordUpstreamConnectError(ctx context.Context, authType string, duration time.Duration) {
	if ctx.Err() != nil {
		return
	}

	p.config.metrics.RecordUpstreamConnect(authType, metrics.DBOutcomeFailure, duration)
}

func closeOnPanic(logger *zap.Logger, closeFn func()) {
	recovered := recover() //nolint:revive // closeOnPanic itself is the deferred function
	if recovered == nil {
		return
	}

	logger.Error("Recovered from panic", zap.Any("panic", recovered), zap.Stack("stacktrace"))

	defer func() {
		if r := recover(); r != nil {
			logger.Error("Recovered from panic during cleanup", zap.Any("panic", r), zap.Stack("stacktrace"))
		}
	}()

	closeFn()
}
