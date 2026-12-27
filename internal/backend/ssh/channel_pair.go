// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package ssh

import (
	"errors"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"go.uber.org/zap"
	"golang.org/x/crypto/ssh"

	"gateway/internal/config"
	"gateway/internal/logging"
	"gateway/internal/sessionrecorder"
)

const defaultSessionStartTimeout = 10 * time.Second

var (
	errSessionStartTimeout = errors.New("session did not start in time")
	errChannelPanicked     = errors.New("channel goroutine panicked")
)

// sessionRecorderFactory creates session recorders.
type sessionRecorderFactory interface {
	newRecorder(logger logging.SessionLogger) sessionrecorder.Recorder
}

// defaultSessionRecorderFactory implements sessionRecorderFactory.
type defaultSessionRecorderFactory struct {
	segment config.SessionRecordingSegmentConfig
}

func (f *defaultSessionRecorderFactory) newRecorder(logger logging.SessionLogger) sessionrecorder.Recorder {
	return sessionrecorder.New(logger, f.segment)
}

// TerminalOutputRecorder is used for tapping into the raw output of a channel.
type TerminalOutputRecorder struct {
	recorder sessionrecorder.Recorder
}

func (c *TerminalOutputRecorder) Write(p []byte) (n int, err error) {
	err = c.recorder.WriteOutputEvent(p)

	return len(p), err
}

// channel is one end of an open SSH channel: the channel itself plus its incoming
// out-of-band requests, the pair returned by ssh.Conn.OpenChannel or ssh.NewChannel.Accept.
type channel struct {
	ch       ssh.Channel
	requests <-chan *ssh.Request
}

type ChannelPair struct {
	logger logging.Logger

	// sshChannelCtx carries channel-level context
	sshChannelCtx *sshChannelContext

	source channel
	target channel

	// SSH username (for session recording)
	sshUsername string

	// Factory for creating session recorders
	recorderFactory sessionRecorderFactory

	// sessionStartTimeout bounds the wait for a session-start request before serve() gives up.
	sessionStartTimeout time.Duration

	// channelEOFTimeout and channelCloseTimeout configure the data copiers' teardown waits.
	channelEOFTimeout   time.Duration
	channelCloseTimeout time.Duration

	ptyRequestOnce sync.Once

	// Whether a goroutine serving the channel panicked
	panicked atomic.Bool
}

// NewChannelPair creates a new ChannelPair with the default timeouts.
func NewChannelPair(
	logger logging.Logger,
	sshChannelCtx *sshChannelContext,
	sshUsername string,
	source, target channel,
	recorderFactory sessionRecorderFactory,
) *ChannelPair {
	return &ChannelPair{
		logger:              logger,
		sshChannelCtx:       sshChannelCtx,
		sshUsername:         sshUsername,
		source:              source,
		target:              target,
		recorderFactory:     recorderFactory,
		sessionStartTimeout: defaultSessionStartTimeout,
		channelEOFTimeout:   defaultChannelEOFTimeout,
		channelCloseTimeout: defaultChannelCloseTimeout,
	}
}

// serve relays the channel until it ends and returns why it ended badly, or nil.
func (c *ChannelPair) serve() (err error) {
	defer func() {
		if c.panicked.Load() {
			err = errChannelPanicked
		}
	}()
	defer closeOnPanic(c.logger.System, c.abort)

	logger := c.logger

	var (
		rec          sessionrecorder.Recorder
		recMu        sync.RWMutex
		ptyRequested atomic.Bool
	)

	// Create default asciinema header
	asciinemaHeader := sessionrecorder.AsciicastHeader{
		Version:   2,
		Timestamp: time.Now().Unix(),
		User:      c.sshUsername,
	}

	// Handle the source channel's requests
	sourceEOFTrigger := make(chan RequestHandlerFlushTrigger, 1)
	sourceRequestHandler := &RequestHandler{
		logger:            c.logger,
		sshRequestCtx:     &sshRequestContext{sshChannelContext: c.sshChannelCtx, source: c.sshChannelCtx.sourceLabel},
		abort:             c.abort,
		flushTrigger:      sourceEOFTrigger,
		sourceRequestChan: c.source.requests,
		targetChannel:     c.target.ch,
		onPtyRequest: func(req ptyReq) {
			// Set the asciinema header with the pty request details only once
			c.ptyRequestOnce.Do(func() {
				ptyRequested.Store(true)

				asciinemaHeader.Width = int(req.WidthColumns)
				asciinemaHeader.Height = int(req.HeightRows)
			})
		},
		onWindowChange: func(req windowChangeReq) {
			recMu.RLock()

			r := rec

			recMu.RUnlock()

			if r == nil {
				return
			}

			if err := r.WriteResizeEvent(int(req.WidthColumns), int(req.HeightRows)); err != nil {
				logger.System.Error("failed to write resize event", zap.Error(err))
			}
		},
	}
	sourceSessionSignals := sourceRequestHandler.handleRequests()

	// Handle the target channel's requests
	targetEOFTrigger := make(chan RequestHandlerFlushTrigger, 1)
	targetRequestHandler := &RequestHandler{
		logger:            c.logger,
		sshRequestCtx:     &sshRequestContext{sshChannelContext: c.sshChannelCtx, source: c.sshChannelCtx.targetLabel},
		abort:             c.abort,
		flushTrigger:      targetEOFTrigger,
		sourceRequestChan: c.target.requests,
		targetChannel:     c.source.ch,
		onPtyRequest:      nil,
		onWindowChange:    nil,
	}
	targetSessionSignals := targetRequestHandler.handleRequests()

	var command string

	if c.sshChannelCtx.channelType == channelTypeSession {
		// Wait for session to start from source prior to starting the data copying
		select {
		case command = <-sourceSessionSignals.started:
			logger.System.Debug("Source session started", zap.String("command", command))
			asciinemaHeader.Command = command
		case <-time.After(c.sessionStartTimeout):
			c.close()

			return errSessionStartTimeout
		}
	}

	var processor io.Writer

	if shouldStartRecorder(command, ptyRequested.Load()) {
		recMu.Lock()

		logger.Session = logger.Session.With(
			zap.Dict(fieldSSH, c.sshChannelCtx.sshFields(
				zap.Dict(fieldChannel, zap.String(fieldID, c.sshChannelCtx.channelID)),
			)...),
		)
		rec = c.recorderFactory.newRecorder(logger.Session)

		recMu.Unlock()

		defer rec.Stop()

		// Write the asciinema header to the recorder
		// Note: We are relying on the convention that 'pty-req' will be sent prior to 'shell' and 'exec' requests,
		// so we should have already set the asciinema header with the pty request details
		// in the onPtyRequest() callback on the sourceRequestHandler
		err := rec.WriteHeader(asciinemaHeader)
		if err != nil {
			logger.System.Error("failed to write asciinema header", zap.Error(err))
		}

		processor = &TerminalOutputRecorder{recorder: rec}
	}

	copier := &BidirectionalCopier{
		logger: logger.System,
		abort:  c.abort,
		SourceToTarget: ChannelCopyPair{
			logger:          logger.System,
			Src:             c.source.ch,
			Dst:             c.target.ch,
			EOFTriggerCh:    sourceEOFTrigger,
			ChannelClosedCh: sourceSessionSignals.finished,
			eofTimeout:      c.channelEOFTimeout,
			closeTimeout:    c.channelCloseTimeout,
		},

		TargetToSource: ChannelCopyPair{
			logger:          logger.System,
			Src:             c.target.ch,
			Dst:             c.source.ch,
			EOFTriggerCh:    targetEOFTrigger,
			ChannelClosedCh: targetSessionSignals.finished,
			Tap:             processor,
			eofTimeout:      c.channelEOFTimeout,
			closeTimeout:    c.channelCloseTimeout,
		},
	}

	return copier.start()
}

// abort closes both channel ends after a goroutine serving them panicked.
func (c *ChannelPair) abort() {
	c.panicked.Store(true)
	c.close()
}

// shouldStartRecorder reports whether a session is interactive: a shell, or an exec after a pty-req like `ssh -t bash`.
func shouldStartRecorder(command string, ptyRequested bool) bool {
	return command == requestTypeShell || (ptyRequested && strings.HasPrefix(command, requestTypeExec))
}

func (c *ChannelPair) close() {
	_ = c.source.ch.Close()
	_ = c.target.ch.Close()
}
