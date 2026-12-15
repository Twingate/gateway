// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package ssh

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

func Test_SSHContext_SSHFields_NonEmptyString(t *testing.T) {
	enc := zapcore.NewMapObjectEncoder()
	// Empty server version
	sshCtx := &sshContext{sessionID: "test-conn", username: "gateway", clientVersion: "SSH-2.0-client"}
	zap.Dict(fieldSSH, sshCtx.sshFields()...).AddTo(enc)

	assert.Equal(
		t,
		map[string]any{"ssh": map[string]any{
			"session_id":     "test-conn",
			"client_version": "SSH-2.0-client",
			"username":       "gateway",
		}},
		enc.Fields,
	)
}
