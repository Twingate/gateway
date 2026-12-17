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

type AuditLogger struct {
	logger *zap.Logger
}

func NewAuditLogger(logger *zap.Logger) AuditLogger {
	return AuditLogger{logger: logger}
}

func (l AuditLogger) With(fields ...zap.Field) AuditLogger {
	return AuditLogger{logger: l.logger.With(fields...)}
}

// Log writes the event namespace.event.
func (l AuditLogger) Log(namespace, event string, fields ...zap.Field) {
	l.logger.Info(namespace+"."+event, fields...)
}

type SessionLogger struct {
	logger *zap.Logger
}

func NewSessionLogger(logger *zap.Logger) SessionLogger {
	return SessionLogger{logger: logger}
}

func (l SessionLogger) With(fields ...zap.Field) SessionLogger {
	return SessionLogger{logger: l.logger.With(fields...)}
}

func (l SessionLogger) Log(fields ...zap.Field) {
	l.logger.Info("", fields...)
}

// New builds the loggers from the log configuration. Categories configured with the same output
// share one writer.
func New(cfg config.LogConfig) (Logger, error) {
	w := writers{}
	logger := Logger{writers: w}

	var err error

	logger.System, err = w.newLogger(
		SystemLoggerName,
		cfg.System.Output,
		cfg.System.Level,
		systemEncoderConfig(),
		zap.String("version", version.Version),
	)
	if err != nil {
		return Logger{}, err
	}

	audit, err := w.newLogger(
		AuditLoggerName,
		cfg.Audit.Output,
		zapcore.InfoLevel,
		auditEncoderConfig(),
		zap.String("version", auditLogSchemaVersion),
	)
	if err != nil {
		_ = logger.Close()

		return Logger{}, err
	}

	logger.Audit = NewAuditLogger(audit)

	session, err := w.newLogger(
		SessionLoggerName,
		cfg.SessionRecording.Output,
		zapcore.InfoLevel,
		sessionEncoderConfig(),
		zap.String("version", sessionRecordingSchemaVersion),
	)
	if err != nil {
		_ = logger.Close()

		return Logger{}, err
	}

	logger.Session = NewSessionLogger(session)

	return logger, nil
}

func NewNop() Logger {
	return Logger{
		System:  zap.NewNop(),
		Audit:   NewAuditLogger(zap.NewNop()),
		Session: NewSessionLogger(zap.NewNop()),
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
func (l Logger) WithConn(connID string, claims *token.GATClaims) Logger {
	connIDField := zap.String("conn_id", connID)
	resourceField := zap.Object("resource", claims.Resource)
	identityFields := []zap.Field{
		connIDField,
		zap.Object("user", claims.User),
		zap.Object("device", claims.Device),
		resourceField,
	}

	l.System = l.System.With(connIDField, resourceField)
	l.Audit = l.Audit.With(identityFields...)
	l.Session = l.Session.With(identityFields...)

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

func (w writers) newLogger(
	name string,
	output config.LogOutputConfig,
	level zapcore.Level,
	encoderConfig zapcore.EncoderConfig,
	fields ...zap.Field,
) (*zap.Logger, error) {
	writer, err := w.open(output)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}

	core := zapcore.NewCore(zapcore.NewJSONEncoder(encoderConfig), writer, level)
	logger := zap.New(core, zap.WithCaller(encoderConfig.CallerKey != ""))

	return logger.Named(name).With(fields...), nil
}

func systemEncoderConfig() zapcore.EncoderConfig {
	return zapcore.EncoderConfig{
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
	}
}

func auditEncoderConfig() zapcore.EncoderConfig {
	return zapcore.EncoderConfig{
		TimeKey:        "ts",
		NameKey:        "category",
		MessageKey:     "event",
		LineEnding:     zapcore.DefaultLineEnding,
		EncodeTime:     utcTimeEncoder,
		EncodeDuration: zapcore.SecondsDurationEncoder,
	}
}

func sessionEncoderConfig() zapcore.EncoderConfig {
	return zapcore.EncoderConfig{
		TimeKey:        "ts",
		NameKey:        "category",
		LineEnding:     zapcore.DefaultLineEnding,
		EncodeTime:     utcTimeEncoder,
		EncodeDuration: zapcore.SecondsDurationEncoder,
	}
}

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
