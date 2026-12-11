// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package ssh

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"go.uber.org/zap/zapcore"
)

func Test_SSHContext_SSHFields_KnownField(t *testing.T) {
	// A connection that failed before the downstream handshake knows only the username.
	enc := zapcore.NewMapObjectEncoder()
	(&sshContext{username: "gateway"}).sshFields().AddTo(enc)

	assert.Equal(t, map[string]any{"ssh": map[string]any{"username": "gateway"}}, enc.Fields)
}
