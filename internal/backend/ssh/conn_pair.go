// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package ssh

import (
	"errors"
	"net"
	"sync"
	"sync/atomic"

	"go.uber.org/zap"
	"golang.org/x/crypto/ssh"

	"gateway/internal/logging"
)

var errConnectionPanicked = errors.New("connection goroutine panicked")

const (
	labelDownstream = "downstream"
	labelUpstream   = "upstream"
)

// Channel types (RFC 4254).
const (
	channelTypeSession        = "session"
	channelTypeDirectTCPIP    = "direct-tcpip"
	channelTypeForwardedTCPIP = "forwarded-tcpip"
	channelTypeX11            = "x11"
)

// SSH direct-tcpip / forwarded-tcpip channel open payload
// see: https://datatracker.ietf.org/doc/html/rfc4254#section-7.2
type tcpipChannelOpen struct {
	DestAddr string
	DestPort uint32
	OrigAddr string
	OrigPort uint32
}

// Global request types (RFC 4254).
const (
	globalRequestTCPIPForward       = "tcpip-forward"
	globalRequestCancelTCPIPForward = "cancel-tcpip-forward"
)

// SSH tcpip-forward / cancel-tcpip-forward global request payload
// see: https://datatracker.ietf.org/doc/html/rfc4254#section-7.1
type tcpipForwardReq struct {
	BindAddr string
	BindPort uint32
}

// SSH tcpip-forward reply payload, sent only when the request asked for a dynamic port (bind
// port 0); carries the port the server actually allocated.
// see: https://datatracker.ietf.org/doc/html/rfc4254#section-7.1
type tcpipForwardReply struct {
	BoundPort uint32
}

// Denylists for channel types per direction.
var (
	// disallowedDownstreamChannelTypes are channel types not allowed from downstream client.
	disallowedDownstreamChannelTypes = map[string]bool{
		channelTypeX11:            true, // server→client per RFC 4254 §6.3.2
		channelTypeForwardedTCPIP: true, // server→client per RFC 4254 §7.2
	}

	// disallowedUpstreamChannelTypes are channel types not allowed from upstream server.
	disallowedUpstreamChannelTypes = map[string]bool{
		channelTypeSession:     true, // client→server per RFC 4254 §6.1
		channelTypeDirectTCPIP: true, // client→server per RFC 4254 §7.2
		channelTypeX11:         true, // not supported by gateway
	}
)

// Denylists for global request types per direction.
//
// The OpenSSH host-key advertisement/proof extension manages host keys between two directly
// connected SSH peers, so both of its request types are blocked in both directions rather than
// relayed across the proxy's two connections: forwarding it would leak the upstream's host keys
// and internal hostname to the client. See
// https://datatracker.ietf.org/doc/draft-miller-sshm-hostkey-update/.
var (
	// disallowedDownstreamGlobalRequests are global request types not allowed from downstream client.
	disallowedDownstreamGlobalRequests = map[string]bool{
		"hostkeys-00@openssh.com":       true, // not proxied across connections
		"hostkeys-prove-00@openssh.com": true, // not proxied across connections
	}

	// disallowedUpstreamGlobalRequests are global request types not allowed from upstream server.
	disallowedUpstreamGlobalRequests = map[string]bool{
		globalRequestTCPIPForward:       true, // client→server per RFC 4254 §7.1
		globalRequestCancelTCPIPForward: true, // client→server per RFC 4254 §7.1
		"hostkeys-00@openssh.com":       true, // not proxied across connections
		"hostkeys-prove-00@openssh.com": true, // not proxied across connections
	}
)

// connection is one side of an established SSH connection: the trio returned by
// ssh.NewClientConn or ssh.NewServerConn.
type connection struct {
	conn     ssh.Conn
	channels <-chan ssh.NewChannel
	requests <-chan *ssh.Request
}

type ConnPair struct {
	logger logging.Logger
	sshCtx *sshContext

	downstream connection
	upstream   connection

	recorderFactory sessionRecorderFactory

	// Counter for opened channels
	channelCount atomic.Int32

	// Whether a goroutine serving the connection panicked
	panicked atomic.Bool

	// Wait group for all channel pairs to be finished
	wg sync.WaitGroup
}

func NewConnPair(
	logger logging.Logger,
	sshCtx *sshContext,
	downstream, upstream connection,
	recorderFactory sessionRecorderFactory,
) *ConnPair {
	return &ConnPair{
		logger:          logger,
		sshCtx:          sshCtx,
		downstream:      downstream,
		upstream:        upstream,
		recorderFactory: recorderFactory,
	}
}

func (c *ConnPair) ChannelsOpened() int {
	return int(c.channelCount.Load())
}

func (c *ConnPair) serve() error {
	// When either side closes, close the other to unblock all ranging goroutines.
	c.wg.Go(func() {
		defer closeOnPanic(c.logger.System, c.abort)

		_ = c.downstream.conn.Wait()

		if err := c.upstream.conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			c.logger.System.Debug("Failed to close upstream connection", zap.Error(err))
		}
	})

	c.wg.Go(func() {
		defer closeOnPanic(c.logger.System, c.abort)

		_ = c.upstream.conn.Wait()

		if err := c.downstream.conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			c.logger.System.Debug("Failed to close downstream connection", zap.Error(err))
		}
	})

	// Forward global requests in both directions
	c.wg.Go(func() {
		defer closeOnPanic(c.logger.System, c.abort)

		c.handleGlobalRequests(
			c.downstream.requests,
			c.upstream.conn,
			disallowedDownstreamGlobalRequests,
			labelDownstream,
		)
	})

	c.wg.Go(func() {
		defer closeOnPanic(c.logger.System, c.abort)

		c.handleGlobalRequests(
			c.upstream.requests,
			c.downstream.conn,
			disallowedUpstreamGlobalRequests,
			labelUpstream,
		)
	})

	// Forward channels in both directions
	c.wg.Go(func() {
		defer closeOnPanic(c.logger.System, c.abort)

		c.forwardChannels(
			c.downstream.channels,
			c.upstream.conn,
			disallowedDownstreamChannelTypes,
			labelDownstream,
			labelUpstream,
		)
	})

	c.wg.Go(func() {
		defer closeOnPanic(c.logger.System, c.abort)

		c.forwardChannels(
			c.upstream.channels,
			c.downstream.conn,
			disallowedUpstreamChannelTypes,
			labelUpstream,
			labelDownstream,
		)
	})

	c.wg.Wait()

	if c.panicked.Load() {
		return errConnectionPanicked
	}

	return nil
}

func (c *ConnPair) forwardChannels(
	channels <-chan ssh.NewChannel,
	targetConn ssh.Conn,
	disallowedTypes map[string]bool,
	source, target string,
) {
	for newChannel := range channels {
		channelType := newChannel.ChannelType()

		channelFields, err := channelOpenFields(channelType, newChannel.ExtraData())
		if err != nil {
			c.logger.System.Error("Failed to parse channel open", zap.Error(err))
		}

		sshChannelCtx := newSSHChannelContext(c.sshCtx, channelType, source, target, channelFields)
		rejectedField := zap.Dict(fieldSSH, sshChannelCtx.sshFields(
			zap.Dict(fieldChannel, sshChannelCtx.channelFields(zap.String(fieldStatus, "rejected"))...),
		)...)

		if disallowedTypes[channelType] {
			c.logger.Audit.LogEvent("ssh.channel", rejectedField, zap.String(fieldError, "disallowed_type"))

			if err := newChannel.Reject(ssh.Prohibited, "channel type not allowed"); err != nil {
				c.logger.System.Error("Failed to reject channel", zap.Error(err))
			}

			continue
		}

		targetChannel, targetRequests, err := targetConn.OpenChannel(channelType, newChannel.ExtraData())
		if err != nil {
			c.logger.System.Error("Failed to open target channel", zap.Error(err))
			c.logger.Audit.LogEvent("ssh.channel", rejectedField, zap.String(fieldError, "open_failed"))

			if err := newChannel.Reject(ssh.ConnectionFailed, "failed to open target channel"); err != nil {
				c.logger.System.Error("Failed to reject source channel", zap.Error(err))
			}

			continue
		}

		sourceChannel, sourceRequests, err := newChannel.Accept()
		if err != nil {
			c.logger.System.Error("Failed to accept source channel", zap.Error(err))
			c.logger.Audit.LogEvent("ssh.channel", rejectedField, zap.String(fieldError, "open_failed"))

			if err := targetChannel.Close(); err != nil {
				c.logger.System.Error("Failed to close target channel", zap.Error(err))
			}

			go ssh.DiscardRequests(targetRequests)

			continue
		}

		c.channelCount.Add(1)

		c.logger.Audit.LogEvent(
			"ssh.channel",
			zap.Dict(fieldSSH, sshChannelCtx.sshFields(
				zap.Dict(fieldChannel, sshChannelCtx.channelFields(zap.String(fieldStatus, "opened"))...),
			)...),
		)

		channelPair := NewChannelPair(
			c.logger,
			sshChannelCtx,
			c.upstream.conn.User(),
			channel{ch: sourceChannel, requests: sourceRequests},
			channel{ch: targetChannel, requests: targetRequests},
			c.recorderFactory,
		)

		c.wg.Go(func() {
			closedField := zap.Dict(fieldSSH, sshChannelCtx.sshFields(
				zap.Dict(fieldChannel, sshChannelCtx.channelFields(zap.String(fieldStatus, "closed"))...),
			)...)

			err := channelPair.serve()
			if err == nil {
				c.logger.Audit.LogEvent("ssh.channel", closedField)

				return
			}

			c.logger.System.Error("Failed to relay channel", zap.Error(err))
			c.logger.Audit.LogEvent("ssh.channel", closedField, zap.String(fieldError, "internal_error"))
		})
	}
}

func (c *ConnPair) handleGlobalRequests(
	requests <-chan *ssh.Request,
	dst ssh.Conn,
	disallowedTypes map[string]bool,
	source string,
) {
	for req := range requests {
		c.handleGlobalRequest(req, dst, disallowedTypes, source)
	}
}

func (c *ConnPair) handleGlobalRequest(
	req *ssh.Request,
	dst ssh.Conn,
	disallowedTypes map[string]bool,
	source string,
) {
	accepted, replyPayload := c.forwardGlobalRequest(req, dst, disallowedTypes, source)

	if err := req.Reply(accepted, replyPayload); err != nil {
		c.logger.System.Error("Failed to reply to global request", zap.Error(err))
	}
}

// forwardGlobalRequest forwards a global request to dst and returns the reply to send back.
func (c *ConnPair) forwardGlobalRequest(
	req *ssh.Request,
	dst ssh.Conn,
	disallowedTypes map[string]bool,
	source string,
) (accepted bool, replyPayload []byte) {
	extraRequestFields, parseErr := globalRequestLogFields(req.Type, req.Payload)
	if parseErr != nil {
		c.logger.System.Error("Failed to parse global request", zap.Error(parseErr))
	}

	if disallowedTypes[req.Type] {
		c.logger.Audit.LogEvent(
			"ssh.global_request",
			zap.Dict(fieldSSH, c.sshCtx.sshFields(
				zap.Dict(fieldGlobalRequest, requestFields(req.Type, source, extraRequestFields...)...),
			)...),
			zap.String(fieldError, "disallowed_type"),
		)

		return false, nil
	}

	accepted, replyPayload, err := dst.SendRequest(req.Type, req.WantReply, req.Payload)
	if err != nil {
		c.logger.System.Error("Failed to forward global request", zap.Error(err))
		c.logger.Audit.LogEvent(
			"ssh.global_request",
			zap.Dict(fieldSSH, c.sshCtx.sshFields(
				zap.Dict(fieldGlobalRequest, requestFields(req.Type, source, extraRequestFields...)...),
			)...),
			zap.String(fieldError, "forward_failed"),
		)

		return false, nil
	}

	// SendRequest's accepted result is meaningless when no reply was asked for.
	if req.WantReply {
		extraRequestFields = append(extraRequestFields, zap.Bool(fieldAccepted, accepted))
	}

	if accepted {
		replyFields, err := globalRequestReplyLogFields(req.Type, replyPayload)
		if err != nil {
			c.logger.System.Error("Failed to parse global request reply", zap.Error(err))
		}

		extraRequestFields = append(extraRequestFields, replyFields...)
	}

	c.logger.Audit.LogEvent(
		"ssh.global_request",
		zap.Dict(fieldSSH, c.sshCtx.sshFields(
			zap.Dict(fieldGlobalRequest, requestFields(req.Type, source, extraRequestFields...)...),
		)...),
	)

	return accepted, replyPayload
}

// abort closes both connections after a goroutine serving them panicked.
func (c *ConnPair) abort() {
	c.panicked.Store(true)
	c.close()
}

func (c *ConnPair) close() {
	if err := c.downstream.conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		c.logger.System.Error("Failed to close downstream connection", zap.Error(err))
	}

	if err := c.upstream.conn.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
		c.logger.System.Error("Failed to close upstream connection", zap.Error(err))
	}
}

// channelOpenFields returns the forwarding details parsed from a direct-tcpip or forwarded-tcpip
// channel open payload for audit logging; it returns no fields for other channel types.
func channelOpenFields(channelType string, payload []byte) ([]zap.Field, error) {
	switch channelType {
	case channelTypeDirectTCPIP, channelTypeForwardedTCPIP:
		var open tcpipChannelOpen
		if err := ssh.Unmarshal(payload, &open); err != nil {
			return nil, err
		}

		return []zap.Field{
			zap.String(fieldDestinationAddress, open.DestAddr),
			zap.Uint32(fieldDestinationPort, open.DestPort),
			zap.String(fieldOriginatorAddress, open.OrigAddr),
			zap.Uint32(fieldOriginatorPort, open.OrigPort),
		}, nil
	default:
		return nil, nil
	}
}

// globalRequestLogFields returns the type-specific audit-log fields parsed from a global
// request payload; it returns no fields for request types with no auditable detail.
func globalRequestLogFields(reqType string, payload []byte) ([]zap.Field, error) {
	switch reqType {
	case globalRequestTCPIPForward, globalRequestCancelTCPIPForward:
		var fwd tcpipForwardReq
		if err := ssh.Unmarshal(payload, &fwd); err != nil {
			return nil, err
		}

		return []zap.Field{
			zap.String(fieldBindAddress, fwd.BindAddr),
			zap.Uint32(fieldBindPort, fwd.BindPort),
		}, nil
	default:
		return nil, nil
	}
}

// globalRequestReplyLogFields returns the type-specific audit-log fields parsed from an accepted
// global request's reply payload; it returns no fields for request types with no reply-derived detail.
func globalRequestReplyLogFields(reqType string, payload []byte) ([]zap.Field, error) {
	switch reqType {
	case globalRequestTCPIPForward:
		if len(payload) == 0 {
			return nil, nil
		}

		var reply tcpipForwardReply
		if err := ssh.Unmarshal(payload, &reply); err != nil {
			return nil, err
		}

		return []zap.Field{zap.Uint32(fieldAllocatedPort, reply.BoundPort)}, nil
	default:
		return nil, nil
	}
}
