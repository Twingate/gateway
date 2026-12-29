// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package logging

import (
	"bytes"
	"encoding/json/v2"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"gateway/internal/config"
	"gateway/internal/token"
	"gateway/internal/util/version"
)

func TestNew(t *testing.T) {
	logger, err := New(config.LogConfig{System: config.LogSystemConfig{Level: zapcore.DebugLevel}})
	require.NoError(t, err)

	tests := []struct {
		name       string
		logger     *zap.Logger
		wantName   string
		wantLevel  zapcore.Level
		wantCaller bool
	}{
		{
			name:       "system",
			logger:     logger.System,
			wantName:   "system",
			wantLevel:  zapcore.DebugLevel,
			wantCaller: true,
		},
		{
			name:      "audit",
			logger:    logger.Audit.logger,
			wantName:  "audit",
			wantLevel: zapcore.InfoLevel,
		},
		{
			name:      "session_recording",
			logger:    logger.Session.logger,
			wantName:  "session_recording",
			wantLevel: zapcore.InfoLevel,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.wantName, tt.logger.Name())
			assert.Equal(t, tt.wantLevel, tt.logger.Level())
			assert.Equal(t, tt.wantCaller, tt.logger.Check(zapcore.InfoLevel, "").Caller.Defined)
		})
	}
}

type fixedClock time.Time

func (c fixedClock) Now() time.Time { return time.Time(c) }

func (fixedClock) NewTicker(d time.Duration) *time.Ticker { return time.NewTicker(d) }

func TestNew_EncodedLines(t *testing.T) {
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

	logger, err := New(config.LogConfig{
		System:           config.LogSystemConfig{Output: output},
		Audit:            config.LogAuditConfig{Output: output},
		SessionRecording: config.SessionRecordingConfig{Output: output},
	})
	require.NoError(t, err)

	clock := zap.WithClock(fixedClock(time.Date(2026, 11, 25, 16, 30, 0, 123456789, time.FixedZone("", 8*60*60))))
	logger.System = logger.System.WithOptions(clock, zap.WithCaller(false))
	logger.Audit.logger = logger.Audit.logger.WithOptions(clock)
	logger.Session.logger = logger.Session.logger.WithOptions(clock)

	logger = logger.WithConn("conn-1", "ssh.internal:22", "ssh.internal", 22, &token.GATClaims{
		User:     token.User{ID: "user-1", Username: "alex@acme.int", Groups: []string{"Engineering"}},
		Device:   token.Device{ID: "device-1"},
		Resource: token.Resource{ID: "resource-1", Type: token.ResourceTypeSSH, Address: "ssh.acme.int"},
	})

	logger.System.Info("started")
	logger.Audit.LogEvent("ssh.connect")
	logger.Session.LogSegment(zap.Int("asciicast_sequence_num", 1))
	require.NoError(t, writer.Close())

	content, err := io.ReadAll(reader)
	require.NoError(t, err)

	var got []map[string]any

	for line := range bytes.Lines(content) {
		var fields map[string]any

		// encoding/json/v2 rejects a key that appears twice in a line.
		require.NoError(t, json.Unmarshal(line, &fields))

		got = append(got, fields)
	}

	ts := "2026-11-25T08:30:00.123Z"
	user := map[string]any{"id": "user-1", "username": "alex@acme.int", "groups": []any{"Engineering"}}
	device := map[string]any{"id": "device-1"}
	resource := map[string]any{"id": "resource-1", "type": "SSH", "address": "ssh.acme.int"}

	assert.Equal(t, []map[string]any{
		{
			"ts":                ts,
			"levelname":         "info",
			"logger":            "system",
			"message":           "started",
			"version":           version.Version,
			"conn_id":           "conn-1",
			"requested_address": map[string]any{"raw": "ssh.internal:22", "host": "ssh.internal", "port": float64(22)},
			"resource":          resource,
		},
		{
			"ts":                ts,
			"category":          "audit",
			"event":             "ssh.connect",
			"version":           "1",
			"conn_id":           "conn-1",
			"requested_address": map[string]any{"host": "ssh.internal", "port": float64(22)},
			"user":              user,
			"device":            device,
			"resource":          resource,
		},
		{
			"ts":                     ts,
			"category":               "session_recording",
			"version":                "1",
			"conn_id":                "conn-1",
			"requested_address":      map[string]any{"host": "ssh.internal", "port": float64(22)},
			"user":                   user,
			"device":                 device,
			"resource":               resource,
			"asciicast_sequence_num": float64(1),
		},
	}, got)
}

func TestWriters_Open(t *testing.T) {
	tests := []struct {
		name     string
		output   config.LogOutputConfig
		wantKey  string
		wantFile *os.File
	}{
		{
			name:     "stdout",
			output:   config.LogOutputConfig{Stdout: &config.LogStandardOutputConfig{}},
			wantKey:  "stdout",
			wantFile: os.Stdout,
		},
		{
			name:     "stderr",
			output:   config.LogOutputConfig{Stderr: &config.LogStandardErrorConfig{}},
			wantKey:  "stderr",
			wantFile: os.Stderr,
		},
		{
			name:     "empty config defaults to stderr",
			output:   config.LogOutputConfig{},
			wantKey:  "stderr",
			wantFile: os.Stderr,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := writers{}
			writer, err := w.open(tt.output)
			require.NoError(t, err)

			assert.Equal(t, zapcore.Lock(tt.wantFile), writer)
			assert.Same(t, writer, w[tt.wantKey])
		})
	}

	t.Run("shares the open writer of the same output", func(t *testing.T) {
		w := writers{}
		output := config.LogOutputConfig{Stdout: &config.LogStandardOutputConfig{}}
		writer, err := w.open(output)
		require.NoError(t, err)

		shared, err := w.open(output)
		require.NoError(t, err)

		assert.Same(t, writer, shared)
	})

	t.Run("a file named stdout does not share the stdout stream", func(t *testing.T) {
		t.Chdir(t.TempDir())

		w := writers{}
		stdout, err := w.open(config.LogOutputConfig{Stdout: &config.LogStandardOutputConfig{}})
		require.NoError(t, err)

		file, err := w.open(config.LogOutputConfig{File: &config.LogFileOutputConfig{Path: "stdout"}})
		require.NoError(t, err)
		t.Cleanup(func() { _ = Logger{writers: w}.Close() })

		assert.NotSame(t, stdout, file)
		assert.FileExists(t, "stdout")
	})
}

func TestNew_UnwritableFile(t *testing.T) {
	parent := filepath.Join(t.TempDir(), "not-a-directory")
	require.NoError(t, os.WriteFile(parent, nil, 0600))

	_, err := New(config.LogConfig{
		Audit: config.LogAuditConfig{
			Output: config.LogOutputConfig{File: &config.LogFileOutputConfig{Path: filepath.Join(parent, "audit.log")}},
		},
	})

	assert.ErrorContains(t, err, "audit: ")
}

type mockWriter struct {
	zapcore.WriteSyncer

	closed bool
}

func (m *mockWriter) Close() error {
	m.closed = true

	return nil
}

func TestLogger_Close(t *testing.T) {
	writer := &mockWriter{}
	logger := Logger{writers: writers{"/var/log/gateway/audit.log": writer, "stdout": zapcore.Lock(os.Stdout)}}

	require.NoError(t, logger.Close())
	assert.True(t, writer.closed)
}
