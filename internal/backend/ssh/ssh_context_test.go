// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package ssh

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.uber.org/zap/zapcore"
)

func Test_SSHContext_SSHDict_NonEmptyString(t *testing.T) {
	enc := zapcore.NewMapObjectEncoder()
	// Empty server version
	(&sshContext{sessionID: "test-conn", username: "gateway", clientVersion: "SSH-2.0-client"}).sshDict().AddTo(enc)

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
