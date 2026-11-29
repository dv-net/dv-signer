package main

import (
	"errors"
	"strings"
	"testing"

	"connectrpc.com/connect"
)

func TestDescribeAdminError(t *testing.T) {
	tests := []struct {
		err  error
		want string
	}{
		{connect.NewError(connect.CodeInvalidArgument, errors.New("master password must be 12..1024 bytes")), "master password must be 12..1024 bytes"},
		{connect.NewError(connect.CodeFailedPrecondition, errors.New("vault is already initialized")), "vault is already initialized"},
		{connect.NewError(connect.CodePermissionDenied, errors.New("method not allowed for this client")), "server.admin_uids"},
		{connect.NewError(connect.CodePermissionDenied, errors.New("wrong master password")), "wrong master password"},
		{connect.NewError(connect.CodeUnavailable, errors.New("dial unix x.sock: connect: no such file or directory")), "no such file or directory"},
		{errors.New("passwords do not match"), "passwords do not match"},
	}
	for _, tt := range tests {
		got := describeAdminError(tt.err, "x.sock")
		if !strings.Contains(got, tt.want) {
			t.Errorf("%v: got %q, want it to contain %q", tt.err, got, tt.want)
		}
		if strings.Contains(got, "invalid_argument:") || strings.Contains(got, "failed_precondition:") {
			t.Errorf("%v: raw connect code in message %q", tt.err, got)
		}
	}
}
