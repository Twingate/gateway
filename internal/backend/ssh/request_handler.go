// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package ssh

import (
	"go.uber.org/zap"
	"golang.org/x/crypto/ssh"

	"gateway/internal/logging"
)

const (
	requestTypePty          = "pty-req"
	requestTypeEnv          = "env"
	requestTypeShell        = "shell"
	requestTypeExec         = "exec"
	requestTypeSubsystem    = "subsystem"
	requestTypeWindowChange = "window-change"
)

// auditIgnoredChannelRequests holds the request types with no audit value. Any type not
// listed, including unrecognized custom ones, is audited, so an unusual request stays visible.
var auditIgnoredChannelRequests = map[string]bool{
	requestTypePty:          true,
	requestTypeWindowChange: true,
	"signal":                true,
	"xon-xoff":              true,
	"break":                 true,
	"exit-status":           true,
	"exit-signal":           true,
}

type SessionSignals struct {
	started  chan string // The command that started the session
	finished chan struct{}
}

type RequestHandlerFlushTrigger struct {
	cb func()
}

// SSH pty request structure
// see: https://datatracker.ietf.org/doc/html/rfc4254#section-6.2
type ptyReq struct {
	Term         string
	WidthColumns uint32
	HeightRows   uint32
	WidthPixels  uint32
	HeightPixels uint32
	Modelist     string
}

// SSH env request structure
// see: https://datatracker.ietf.org/doc/html/rfc4254#section-6.4
type envReq struct {
	Name  string
	Value string
}

// SSH exec request structure
// see: https://datatracker.ietf.org/doc/html/rfc4254#section-6.5
type execReq struct {
	Command string
}

// SSH subsystem request structure
// see: https://datatracker.ietf.org/doc/html/rfc4254#section-6.5
type subsystemReq struct {
	Name string
}

// SSH window-change request structure
// see: https://datatracker.ietf.org/doc/html/rfc4254#section-6.7
type windowChangeReq struct {
	WidthColumns uint32
	HeightRows   uint32
	WidthPixels  uint32
	HeightPixels uint32
}

// parseRequestPayload unmarshals request payload and logs error if parsing fails.
func (h *RequestHandler) parseRequestPayload(req *ssh.Request, target any) {
	if err := ssh.Unmarshal(req.Payload, target); err != nil {
		h.logger.System.Error("Failed to parse channel request", zap.Error(err))
	}
}

func (h *RequestHandler) handleRequest(req *ssh.Request, sessionSignals SessionSignals) {
	accepted, startSession, command := h.forwardRequest(req)

	// Reply before signaling session start: the signal unblocks serve() and lets upstream
	// data flow to the client, which must not reach the client before the request reply.
	if err := req.Reply(accepted, nil); err != nil {
		h.logger.System.Error("Failed to reply to channel request", zap.Error(err))
	}

	if startSession {
		h.sessionStarted = true

		sessionSignals.started <- command

		close(sessionSignals.started)
	}
}

// forwardRequest forwards a channel request to the target channel and reports whether the target
// accepted it, along with the command to start a session with when the request starts one.
func (h *RequestHandler) forwardRequest(req *ssh.Request) (accepted, startSession bool, command string) {
	// A shell, exec, or subsystem request starts the session
	// see: https://datatracker.ietf.org/doc/html/rfc4254#section-6.5
	isSessionStartReq := false

	var extraRequestFields []zap.Field

	switch req.Type {
	case requestTypeEnv:
		var envReq envReq
		h.parseRequestPayload(req, &envReq)

		extraRequestFields = append(
			extraRequestFields,
			zap.Dict(fieldEnv, zap.String(fieldName, envReq.Name), zap.String(fieldValue, envReq.Value)),
		)
	case requestTypeShell:
		isSessionStartReq = true
		command = req.Type
	case requestTypeExec:
		isSessionStartReq = true

		var execReq execReq
		h.parseRequestPayload(req, &execReq)

		command = req.Type + " " + execReq.Command
		extraRequestFields = append(extraRequestFields, zap.Dict(fieldExec, zap.String(fieldCommand, execReq.Command)))
	case requestTypeSubsystem:
		isSessionStartReq = true

		var subsystemReq subsystemReq
		h.parseRequestPayload(req, &subsystemReq)

		command = req.Type + " " + subsystemReq.Name
		extraRequestFields = append(
			extraRequestFields,
			zap.Dict(fieldSubsystem, zap.String(fieldName, subsystemReq.Name)),
		)
	case requestTypeWindowChange:
		var windowChangeReq windowChangeReq
		h.parseRequestPayload(req, &windowChangeReq)

		if h.onWindowChange != nil {
			h.onWindowChange(windowChangeReq)
		}
	default:
		// No special handling
	}

	// A channel runs at most one shell, exec, or subsystem request (RFC 4254, Section 6.5).
	// Reject duplicates without forwarding: signaling a second session start would send on
	// the already-closed started channel.
	if isSessionStartReq && h.sessionStarted {
		h.logger.Audit.Error(
			"ssh.channel_request",
			zap.Dict(fieldSSH, h.sshRequestCtx.sshFields(
				zap.Dict(fieldChannel, h.sshRequestCtx.channelFields()...),
				zap.Dict(fieldRequest, requestFields(req.Type, h.sshRequestCtx.source, extraRequestFields...)...),
			)...),
			zap.String(fieldError, "duplicate_session"),
		)

		return false, false, ""
	}

	accepted, err := h.targetChannel.SendRequest(req.Type, req.WantReply, req.Payload)
	if err != nil {
		h.logger.System.Error("Failed to forward channel request", zap.Error(err))
		h.logger.Audit.Error(
			"ssh.channel_request",
			zap.Dict(fieldSSH, h.sshRequestCtx.sshFields(
				zap.Dict(fieldChannel, h.sshRequestCtx.channelFields()...),
				zap.Dict(fieldRequest, requestFields(req.Type, h.sshRequestCtx.source, extraRequestFields...)...),
			)...),
			zap.String(fieldError, "forward_failed"),
		)

		return false, false, ""
	}

	// SendRequest's accepted result is meaningless when no reply was asked for.
	if req.WantReply {
		extraRequestFields = append(extraRequestFields, zap.Bool(fieldAccepted, accepted))
	}

	level := zap.InfoLevel
	if auditIgnoredChannelRequests[req.Type] {
		level = zap.DebugLevel
	}

	// Check first so the fields are only built when the entry is actually written.
	if ce := h.logger.Audit.Check(level, "ssh.channel_request"); ce != nil {
		ce.Write(zap.Dict(fieldSSH, h.sshRequestCtx.sshFields(
			zap.Dict(fieldChannel, h.sshRequestCtx.channelFields()...),
			zap.Dict(fieldRequest, requestFields(req.Type, h.sshRequestCtx.source, extraRequestFields...)...),
		)...))
	}

	// A session starts only when the target accepted the request; without WantReply there is
	// no confirmation and the session starts unconditionally (RFC 4254, Section 6.5).
	startSession = isSessionStartReq && (accepted || !req.WantReply)

	// The target has a pty only once it accepted the request, by the same rule as a session start.
	if req.Type == requestTypePty && (accepted || !req.WantReply) && h.onPtyRequest != nil {
		var ptyReq ptyReq
		h.parseRequestPayload(req, &ptyReq)

		h.onPtyRequest(ptyReq)
	}

	return accepted, startSession, command
}

type RequestHandler struct {
	logger logging.Logger

	// SSH request-level audit context for structured logging
	sshRequestCtx *sshRequestContext

	// abort closes both channel ends after the handler panicked.
	abort func()

	// Trigger used to flush any pending requests
	flushTrigger <-chan RequestHandlerFlushTrigger

	// Go Channel to process incoming SSH channel requests from
	sourceRequestChan <-chan *ssh.Request

	// Target SSH channel to forward SSH channel requests to
	targetChannel ssh.Channel

	// Whether a session-start request (shell, exec, or subsystem) has already started a session;
	// only the handleRequests goroutine touches it
	sessionStarted bool

	// Optional callback for when a pty request is received providing the width and height of the terminal
	onPtyRequest func(req ptyReq)

	// Optional callback for when a window-change request is received
	onWindowChange func(req windowChangeReq)
}

// Processes SSH channel requests from the source go channel and forwards them to the target SSH channel
// on a separate goroutine.
func (h *RequestHandler) handleRequests() SessionSignals {
	sessionSignals := SessionSignals{
		started:  make(chan string, 1),
		finished: make(chan struct{}),
	}

	go func() {
		defer close(sessionSignals.finished)
		// Runs before finished closes, so serve() sees the pair marked panicked.
		defer closeOnPanic(h.logger.System, h.abort)

		for {
			select {
			case req, ok := <-h.sourceRequestChan:
				if !ok {
					// Request channel closed, we are finished
					return
				}
				// Forward the request
				h.handleRequest(req, sessionSignals)

			case trigger, ok := <-h.flushTrigger:
				if !ok {
					h.logger.System.Error("Flush trigger channel closed prematurely")

					return
				}

				// Drain any immediately available requests
				draining := true
				for draining {
					select {
					case req, ok := <-h.sourceRequestChan:
						if !ok {
							// Request channel closed, we are finished
							draining = false
						} else {
							// Forward the request
							h.handleRequest(req, sessionSignals)
						}
					// Make select non-blocking, will enter here when there are no more requests to drain
					default:
						draining = false
					}
				}
				// Call the callback to signal that we have drained any pending requests
				trigger.cb()
			}
		}
	}()

	return sessionSignals
}
