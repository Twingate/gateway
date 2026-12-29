// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package logging

import (
	"errors"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/DeRuina/timberjack"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"

	"gateway/internal/config"
	"gateway/internal/token"
	"gateway/internal/util/version"
)

const (
	SystemLoggerName  = "system"
	AuditLoggerName   = "audit"
	SessionLoggerName = "session_recording"

	auditLogSchemaVersion         = "1"
	sessionRecordingSchemaVersion = "1"
)

type Logger struct {
	System  *zap.Logger
	Audit   AuditLogger
	Session SessionLogger

	writers writers
}

func newSystemLogger(writer zapcore.WriteSyncer, level zapcore.Level) *zap.Logger {
	encoder := zapcore.NewJSONEncoder(zapcore.EncoderConfig{
		TimeKey:        "ts",
		LevelKey:       "levelname",
		NameKey:        "logger",
		CallerKey:      "caller",
		MessageKey:     "message",
		LineEnding:     zapcore.DefaultLineEnding,
		EncodeLevel:    zapcore.LowercaseLevelEncoder,
		EncodeTime:     utcTimeEncoder,
		EncodeDuration: zapcore.SecondsDurationEncoder,
		EncodeCaller:   zapcore.ShortCallerEncoder,
	})

	return zap.New(zapcore.NewCore(encoder, writer, level), zap.AddCaller()).
		Named(SystemLoggerName).
		With(zap.String("version", version.Version))
}

type AuditLogger struct {
	logger *zap.Logger
}

func newAuditLogger(writer zapcore.WriteSyncer) AuditLogger {
	encoder := zapcore.NewJSONEncoder(zapcore.EncoderConfig{
		TimeKey:        "ts",
		NameKey:        "category",
		MessageKey:     "event",
		LineEnding:     zapcore.DefaultLineEnding,
		EncodeTime:     utcTimeEncoder,
		EncodeDuration: zapcore.SecondsDurationEncoder,
	})
	logger := zap.New(zapcore.NewCore(encoder, writer, zapcore.InfoLevel)).
		Named(AuditLoggerName).
		With(zap.String("version", auditLogSchemaVersion))

	return AuditLogger{logger: logger}
}

func (l AuditLogger) With(fields ...zap.Field) AuditLogger {
	return AuditLogger{logger: l.logger.With(fields...)}
}

func (l AuditLogger) LogEvent(name string, fields ...zap.Field) {
	l.logger.Info(name, fields...)
}

type SessionLogger struct {
	logger *zap.Logger
}

func newSessionLogger(writer zapcore.WriteSyncer) SessionLogger {
	encoder := zapcore.NewJSONEncoder(zapcore.EncoderConfig{
		TimeKey:        "ts",
		NameKey:        "category",
		LineEnding:     zapcore.DefaultLineEnding,
		EncodeTime:     utcTimeEncoder,
		EncodeDuration: zapcore.SecondsDurationEncoder,
	})
	logger := zap.New(zapcore.NewCore(encoder, writer, zapcore.InfoLevel)).
		Named(SessionLoggerName).
		With(zap.String("version", sessionRecordingSchemaVersion))

	return SessionLogger{logger: logger}
}

func (l SessionLogger) With(fields ...zap.Field) SessionLogger {
	return SessionLogger{logger: l.logger.With(fields...)}
}

func (l SessionLogger) LogSegment(fields ...zap.Field) {
	l.logger.Info("", fields...)
}

// New builds the loggers from the log configuration. Categories configured with the same output
// share one writer.
func New(cfg config.LogConfig) (Logger, error) {
	w := writers{}
	logger := Logger{writers: w}

	writer, err := w.open(cfg.System.Output)
	if err != nil {
		return Logger{}, fmt.Errorf("%s: %w", SystemLoggerName, err)
	}

	logger.System = newSystemLogger(writer, cfg.System.Level)

	writer, err = w.open(cfg.Audit.Output)
	if err != nil {
		_ = logger.Close()

		return Logger{}, fmt.Errorf("%s: %w", AuditLoggerName, err)
	}

	logger.Audit = newAuditLogger(writer)

	writer, err = w.open(cfg.SessionRecording.Output)
	if err != nil {
		_ = logger.Close()

		return Logger{}, fmt.Errorf("%s: %w", SessionLoggerName, err)
	}

	logger.Session = newSessionLogger(writer)

	return logger, nil
}

func NewNop() Logger {
	return Logger{
		System:  zap.NewNop(),
		Audit:   AuditLogger{logger: zap.NewNop()},
		Session: SessionLogger{logger: zap.NewNop()},
	}
}

// NewObserved returns a logger for tests whose categories all record into one observer.
func NewObserved() (Logger, *observer.ObservedLogs) {
	core, logs := observer.New(zap.DebugLevel)
	logger := zap.New(core)

	return Logger{
		System:  logger.Named(SystemLoggerName),
		Audit:   AuditLogger{logger: logger.Named(AuditLoggerName)},
		Session: SessionLogger{logger: logger.Named(SessionLoggerName)},
	}, logs
}

// WithConn adds the connection fields to every logger.
func (l Logger) WithConn(
	connID, rawAddress, requestedHost string,
	requestedPort int,
	claims *token.GATClaims,
) Logger {
	connIDField := zap.String("conn_id", connID)
	hostField := zap.String("host", requestedHost)
	portField := zap.Int("port", requestedPort)
	resourceField := zap.Object("resource", claims.Resource)
	auditFields := []zap.Field{
		connIDField,
		zap.Dict("requested_address", hostField, portField),
		zap.Object("user", claims.User),
		zap.Object("device", claims.Device),
		resourceField,
	}

	l.System = l.System.With(
		connIDField,
		zap.Dict("requested_address", zap.String("raw", rawAddress), hostField, portField),
		resourceField,
	)
	l.Audit = l.Audit.With(auditFields...)
	l.Session = l.Session.With(auditFields...)

	return l
}

// Close stops the timberjack writers so an ongoing backup compression for a file can finish.
// Stdout and stderr are not closers and stay open.
func (l Logger) Close() error {
	var errs []error

	for _, writer := range l.writers {
		if closer, ok := writer.(io.Closer); ok {
			errs = append(errs, closer.Close())
		}
	}

	return errors.Join(errs...)
}

// writers holds every writer opened so far, keyed by output name or file path.
// Loggers configured with the same output share one writer.
type writers map[string]zapcore.WriteSyncer

func utcTimeEncoder(t time.Time, enc zapcore.PrimitiveArrayEncoder) {
	zapcore.ISO8601TimeEncoder(t.UTC(), enc)
}

func (w writers) open(output config.LogOutputConfig) (zapcore.WriteSyncer, error) {
	var key string

	switch {
	case output.Stdout != nil:
		key = "stdout"
	case output.File != nil:
		key = "file:" + output.File.Path
	case output.Stderr != nil:
		fallthrough
	default:
		key = "stderr"
	}

	if writer, opened := w[key]; opened {
		return writer, nil
	}

	writer, err := newWriter(output)
	if err != nil {
		return nil, err
	}

	w[key] = writer

	return writer, nil
}

func newWriter(output config.LogOutputConfig) (zapcore.WriteSyncer, error) {
	switch {
	case output.Stdout != nil:
		return zapcore.Lock(os.Stdout), nil
	case output.File != nil:
		writer := &timberjack.Logger{
			Filename:    output.File.Path,
			MaxSize:     output.File.Rotation.GetMaxSize(),
			MaxBackups:  output.File.Rotation.GetMaxBackupFiles(),
			MaxAge:      output.File.Rotation.GetMaxBackupAge(),
			Compression: output.File.Rotation.GetCompression(),
		}

		// timberjack opens the file on the first write, so an empty write opens it now and an
		// unwritable path fails startup instead of every log line.
		if _, err := writer.Write(nil); err != nil {
			// The failed write has already started timberjack's backup cleanup goroutine.
			_ = writer.Close()

			return nil, err
		}

		return writer, nil
	case output.Stderr != nil:
		fallthrough
	default:
		return zapcore.Lock(os.Stderr), nil
	}
}
