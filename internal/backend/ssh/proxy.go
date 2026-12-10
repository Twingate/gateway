// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package ssh

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
	"golang.org/x/crypto/ssh"

	"gateway/internal/frontend"
	"gateway/internal/logging"
)

var errShuttingDown = errors.New("shutting down")

// Timeout for connecting to the upstream SSH server.
const upstreamConnTimeout = 10 * time.Second

type Proxy struct {
	mu sync.Mutex

	// Map of all active SSH connections
	connsMap map[frontend.Conn]struct{}

	// Wait group for active SSH connections
	wg sync.WaitGroup

	// Configuration for the proxy
	config Config

	// Whether the proxy is shutting down
	shuttingDown bool
}

func NewProxy(config Config) *Proxy {
	return &Proxy{
		connsMap: map[frontend.Conn]struct{}{},
		config:   config,
	}
}

func (p *Proxy) Start(ctx context.Context, listener net.Listener) error {
	if err := p.config.caProvider.Start(ctx); err != nil {
		return err
	}

	p.config.hostCerts.start(ctx)

	// Start handling incoming SSH connections
	for {
		// Block until a connection is accepted
		conn, err := listener.Accept()
		if err != nil {
			if !errors.Is(err, net.ErrClosed) {
				p.config.logger.System.Error("Failed to accept incoming connection", zap.Error(err))
			}

			break
		}

		// Serve SSH connection in a separate goroutine
		go func() {
			defer closeOnPanic(p.config.logger.System, func() { _ = conn.Close() })

			err := p.serveConn(ctx, conn.(frontend.Conn))
			if err != nil {
				p.config.logger.System.Error("Failed to serve SSH connection", zap.Error(err))
			}
		}()
	}

	return nil
}

func (p *Proxy) Shutdown(_ctx context.Context) {
	// Try to close all the connections to cleanup
	p.mu.Lock()

	p.shuttingDown = true
	for conn := range p.connsMap {
		_ = conn.Close()
	}

	p.mu.Unlock()

	// Wait for all the goroutines handling the SSH connections to finish
	p.wg.Wait()
}

func (p *Proxy) serveConn(ctx context.Context, conn frontend.Conn) error {
	p.mu.Lock()

	if p.shuttingDown {
		p.mu.Unlock()
		// reject the connection and return error
		_ = conn.Close()

		return errShuttingDown
	}

	p.wg.Add(1)
	defer p.wg.Done()

	p.connsMap[conn] = struct{}{}

	p.mu.Unlock()

	defer func() {
		p.mu.Lock()
		delete(p.connsMap, conn)
		p.mu.Unlock()
	}()

	fields := logging.ConnFields(conn.GetID(), conn.GATClaims())
	logger := p.config.logger
	logger.Audit = logger.Audit.With(fields...)
	// ChannelPair records shell sessions through this logger but never sees the GAT claims,
	// so the connection fields have to be added here.
	logger.Session = logger.Session.With(fields...)

	upstream := upstream{
		address:  conn.GetUpstreamAddress(),
		username: p.config.gatewayUsername,
	}

	sshCtx := &sshContext{username: upstream.username}

	downstreamConfig, err := p.config.GetDownstreamConfig(ctx, conn.GetRequestedHost(), conn.GATClaims().Resource)
	if err != nil {
		logger.Audit.Error("ssh.connect", sshCtx.sshFields(), zap.String(fieldError, "downstream_config"))

		_ = conn.Close()

		return err
	}

	// Give the proxyconn.ProxyConn TCP connection to the SSH server to start the SSH handshake
	downstreamSSHConn, downstreamChannels, downstreamRequests, err := ssh.NewServerConn(conn, downstreamConfig)
	if err != nil {
		logger.Audit.Error("ssh.connect", sshCtx.sshFields(), zap.String(fieldError, "handshake_failed"))

		_ = conn.Close()

		return err
	}

	downstreamConn := connection{conn: downstreamSSHConn, channels: downstreamChannels, requests: downstreamRequests}

	sshCtx.sessionID = hex.EncodeToString(downstreamSSHConn.SessionID())
	sshCtx.clientVersion = string(downstreamSSHConn.ClientVersion())

	upstreamConfig, err := p.config.GetUpstreamConfig(ctx, upstream)
	if err != nil {
		logger.Audit.Error("ssh.connect", sshCtx.sshFields(), zap.String(fieldError, "upstream_config"))

		closeDownstreamSSH(downstreamConn, logger.System)

		return err
	}

	// x/crypto/ssh has no typed error for a refused login, but the host key is checked before
	// authentication starts.
	var hostKeyAccepted atomic.Bool

	hostKeyCallback := upstreamConfig.HostKeyCallback
	upstreamConfig.HostKeyCallback = func(hostname string, remote net.Addr, key ssh.PublicKey) error {
		err := hostKeyCallback(hostname, remote, key)
		hostKeyAccepted.Store(err == nil)

		return err
	}

	// Start connection to upstream SSH server
	dialer := net.Dialer{Timeout: upstreamConnTimeout}

	upstreamNetConn, err := dialer.DialContext(ctx, "tcp", upstream.address)
	if err != nil {
		logger.Audit.Error("ssh.connect", sshCtx.sshFields(), zap.String(fieldError, "unreachable_upstream"))

		closeDownstreamSSH(downstreamConn, logger.System)

		return err
	}

	defer func() { _ = upstreamNetConn.Close() }()

	// ssh.NewClientConn takes no context, so closing the socket is what stops a stalled handshake
	// when the gateway shuts down.
	stop := context.AfterFunc(ctx, func() { _ = upstreamNetConn.Close() })

	// Open the SSH connection to the upstream server
	upstreamSSHConn, upstreamChannels, upstreamRequests, err := ssh.NewClientConn(
		upstreamNetConn,
		upstream.address,
		upstreamConfig,
	)

	// The handshake is over, so Shutdown alone ends the connection from here on.
	stop()

	if err != nil {
		reason := "handshake_failed"
		if hostKeyAccepted.Load() {
			reason = "login_rejected"
		}

		logger.Audit.Error("ssh.connect", sshCtx.sshFields(), zap.String(fieldError, reason))

		closeDownstreamSSH(downstreamConn, logger.System)

		return err
	}

	upstreamConn := connection{conn: upstreamSSHConn, channels: upstreamChannels, requests: upstreamRequests}

	sshCtx.serverVersion = string(upstreamSSHConn.ServerVersion())

	logger.Audit.Info("ssh.connect", sshCtx.sshFields())

	recorderFactory := &defaultSessionRecorderFactory{segment: p.config.sessionRecording.Segment}

	sshConnPair := NewConnPair(logger, sshCtx, downstreamConn, upstreamConn, recorderFactory)

	err = sshConnPair.serve()

	sshFields := sshCtx.sshFields(zap.Int(fieldChannelsOpened, sshConnPair.ChannelsOpened()))
	if err != nil {
		logger.Audit.Error("ssh.disconnect", sshFields, zap.String(fieldError, "internal_error"))
	} else {
		logger.Audit.Info("ssh.disconnect", sshFields)
	}

	return nil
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

// closeDownstreamSSH closes the connection and rejects any queued channels.
func closeDownstreamSSH(downstream connection, logger *zap.Logger) {
	_ = downstream.conn.Close()

	for newChannel := range downstream.channels {
		chLogger := logger.With(zap.String("channel_type", newChannel.ChannelType()))
		chLogger.Debug("Rejecting channel")

		if err := newChannel.Reject(ssh.ConnectionFailed, "upstream connection failed"); err != nil {
			chLogger.Error("Failed to reject channel", zap.Error(err))
		}
	}
}
