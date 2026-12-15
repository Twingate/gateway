// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package ssh

import (
	"slices"

	"github.com/google/uuid"
	"go.uber.org/zap"
)

// Audit log field names.
const (
	fieldSSH                = "ssh"
	fieldSessionID          = "session_id"
	fieldClientVersion      = "client_version"
	fieldServerVersion      = "server_version"
	fieldUsername           = "username"
	fieldChannelsOpened     = "channels_opened"
	fieldChannel            = "channel"
	fieldStatus             = "status"
	fieldID                 = "id"
	fieldType               = "type"
	fieldSource             = "source"
	fieldDestinationAddress = "destination_address"
	fieldDestinationPort    = "destination_port"
	fieldOriginatorAddress  = "originator_address"
	fieldOriginatorPort     = "originator_port"
	fieldRequest            = "request"
	fieldExec               = "exec"
	fieldCommand            = "command"
	fieldEnv                = "env"
	fieldSubsystem          = "subsystem"
	fieldName               = "name"
	fieldValue              = "value"
	fieldAccepted           = "accepted"
	fieldGlobalRequest      = "global_request"
	fieldBindAddress        = "bind_address"
	fieldBindPort           = "bind_port"
	fieldAllocatedPort      = "allocated_port"
	fieldError              = "error"
)

// sshContext carries connection-level SSH metadata for audit logging.
type sshContext struct {
	sessionID     string
	username      string
	clientVersion string
	serverVersion string
}

func (s *sshContext) sshDict(extra ...zap.Field) zap.Field {
	return zap.Dict(fieldSSH, slices.Concat([]zap.Field{
		zap.String(fieldSessionID, s.sessionID),
		zap.String(fieldClientVersion, s.clientVersion),
		nonEmptyString(fieldServerVersion, s.serverVersion),
		zap.String(fieldUsername, s.username),
	}, extra)...)
}

func nonEmptyString(key, value string) zap.Field {
	if value == "" {
		return zap.Skip()
	}

	return zap.String(key, value)
}

// sshChannelContext carries channel-level SSH metadata for audit logging.
type sshChannelContext struct {
	*sshContext

	channelID   string
	channelType string
	sourceLabel string
	targetLabel string

	// channelFields carries channel-type-specific open details, e.g. the destination and originator of
	// a TCP/IP forwarding channel.
	channelFields []zap.Field
}

func newSSHChannelContext(
	sshCtx *sshContext,
	channelType, sourceLabel, targetLabel string,
	channelFields []zap.Field,
) *sshChannelContext {
	return &sshChannelContext{
		sshContext:    sshCtx,
		channelID:     uuid.New().String(),
		channelType:   channelType,
		sourceLabel:   sourceLabel,
		targetLabel:   targetLabel,
		channelFields: channelFields,
	}
}

// channelDict builds the channel object of an audit line.
func (c *sshChannelContext) channelDict(extra ...zap.Field) zap.Field {
	return zap.Dict(fieldChannel, slices.Concat([]zap.Field{
		zap.String(fieldID, c.channelID),
		zap.String(fieldType, c.channelType),
		zap.String(fieldSource, c.sourceLabel),
	}, c.channelFields, extra)...)
}

// sshRequestContext carries channel request-level SSH metadata for audit logging.
type sshRequestContext struct {
	*sshChannelContext

	// Side that sent the request, downstream or upstream
	source string
}

// requestDict builds the request object of an ssh.channel_request line, or with key global_request, the
// object of an ssh.global_request line.
func requestDict(key, reqType, source string, extra ...zap.Field) zap.Field {
	return zap.Dict(key, slices.Concat([]zap.Field{
		zap.String(fieldType, reqType),
		zap.String(fieldSource, source),
	}, extra)...)
}
