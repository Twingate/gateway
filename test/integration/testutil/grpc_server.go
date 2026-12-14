// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package testutil

import (
	"net"
	"testing"

	"github.com/stretchr/testify/require"

	"gateway/test/fake"
)

// SetupGRPCServer starts the fake gRPC server and returns its address.
func SetupGRPCServer(t *testing.T) string {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	server := fake.NewGRPCServer()

	go func() {
		_ = server.Serve(listener)
	}()

	t.Cleanup(server.Stop)

	return listener.Addr().String()
}
