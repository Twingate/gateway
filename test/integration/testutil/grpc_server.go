// Copyright (c) Twingate Inc.
// SPDX-License-Identifier: MPL-2.0

package testutil

import (
	"context"
	"errors"
	"io"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/reflection"
	"google.golang.org/grpc/status"

	testpb "google.golang.org/grpc/interop/grpc_testing"
)

func SetupGRPCServer(t *testing.T) string {
	t.Helper()

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)

	server := NewGRPCServer()

	go func() {
		_ = server.Serve(listener)
	}()

	t.Cleanup(server.Stop)

	return listener.Addr().String()
}

// NewGRPCServer returns a gRPC server that serves grpc.testing.TestService, covering the unary,
// server streaming, client streaming and bidirectional streaming RPC types, and server
// reflection. Each RPC fails with the status a request sets in response_status.
func NewGRPCServer() *grpc.Server {
	server := grpc.NewServer()
	testpb.RegisterTestServiceServer(server, &testService{})
	reflection.Register(server)

	return server
}

type testService struct {
	testpb.UnimplementedTestServiceServer
}

func (*testService) EmptyCall(context.Context, *testpb.Empty) (*testpb.Empty, error) {
	return &testpb.Empty{}, nil
}

func (*testService) UnaryCall(_ context.Context, req *testpb.SimpleRequest) (*testpb.SimpleResponse, error) {
	if err := echoStatus(req.GetResponseStatus()); err != nil {
		return nil, err
	}

	return &testpb.SimpleResponse{Payload: newPayload(req.GetResponseSize())}, nil
}

func (*testService) StreamingOutputCall(
	req *testpb.StreamingOutputCallRequest,
	stream grpc.ServerStreamingServer[testpb.StreamingOutputCallResponse],
) error {
	if err := sendResponses(stream, req.GetResponseParameters()); err != nil {
		return err
	}

	return echoStatus(req.GetResponseStatus())
}

func (*testService) StreamingInputCall(
	stream grpc.ClientStreamingServer[testpb.StreamingInputCallRequest, testpb.StreamingInputCallResponse],
) error {
	var size int

	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return stream.SendAndClose(&testpb.StreamingInputCallResponse{
				AggregatedPayloadSize: int32(size), //nolint:gosec // small payloads
			})
		}

		if err != nil {
			return err
		}

		size += len(req.GetPayload().GetBody())
	}
}

func (*testService) FullDuplexCall(
	stream grpc.BidiStreamingServer[testpb.StreamingOutputCallRequest, testpb.StreamingOutputCallResponse],
) error {
	for {
		req, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return nil
		}

		if err != nil {
			return err
		}

		if err := sendResponses(stream, req.GetResponseParameters()); err != nil {
			return err
		}

		if err := echoStatus(req.GetResponseStatus()); err != nil {
			return err
		}
	}
}

type responseSender interface {
	grpc.ServerStream
	Send(response *testpb.StreamingOutputCallResponse) error
}

// sendResponses sends a response of each size in params, each after its interval.
func sendResponses(stream responseSender, params []*testpb.ResponseParameters) error {
	for _, param := range params {
		timer := time.NewTimer(time.Duration(param.GetIntervalUs()) * time.Microsecond)

		select {
		case <-stream.Context().Done():
			timer.Stop()

			return status.FromContextError(stream.Context().Err()).Err()
		case <-timer.C:
		}

		if err := stream.Send(&testpb.StreamingOutputCallResponse{Payload: newPayload(param.GetSize())}); err != nil {
			return err
		}
	}

	return nil
}

func echoStatus(echo *testpb.EchoStatus) error {
	if echo.GetCode() == 0 {
		return nil
	}

	return status.Error(codes.Code(echo.GetCode()), echo.GetMessage()) //nolint:gosec // codes are small and positive
}

func newPayload(size int32) *testpb.Payload {
	return &testpb.Payload{Body: make([]byte, size)}
}
