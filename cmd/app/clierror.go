package main

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"connectrpc.com/connect"
	"github.com/urfave/cli/v3"
)

// cliError is an operator-facing error: main prints its message as plain
// text to stderr and exits with code 1, without the JSON logger.
type cliError struct{ msg string }

func (e *cliError) Error() string { return e.msg }

// adminAction wraps an admin command so its errors become readable messages.
func adminAction(fn cli.ActionFunc) cli.ActionFunc {
	return func(ctx context.Context, cl *cli.Command) error {
		if err := fn(ctx, cl); err != nil {
			if ce, ok := errors.AsType[*cliError](err); ok {
				return ce // already an operator message
			}
			return &cliError{msg: describeAdminError(err, cl.String("socket"))}
		}
		return nil
	}
}

// describeAdminError turns transport and RPC errors into a message with a hint.
// Server messages are static texts (vault errors), never secrets.
func describeAdminError(err error, socket string) string {
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return err.Error()
	}

	msg := ce.Message()
	switch ce.Code() {
	case connect.CodeUnavailable:
		return fmt.Sprintf("cannot connect to the admin socket %s: %s\n"+
			"hint: is the signer running, is --socket the same as server.admin_socket, "+
			"and may your user open the socket (owner/group, mode 0660)?", socket, rootCause(err))
	case connect.CodePermissionDenied:
		if msg == "method not allowed for this client" {
			return "access denied: your uid is not allowed on the admin socket\n" +
				"hint: add it to server.admin_uids in the signer config and restart the signer"
		}
		return msg
	case connect.CodeUnauthenticated:
		return "the signer could not identify the caller of the admin socket: " + msg
	case connect.CodeResourceExhausted:
		return "too many requests, try again in a second"
	case connect.CodeDeadlineExceeded:
		return "the signer did not answer in time"
	default:
		if msg == "" {
			return err.Error()
		}
		return msg
	}
}

// rootCause returns the innermost error text, e.g. "no such file or directory".
func rootCause(err error) string {
	for {
		next := errors.Unwrap(err)
		if next == nil {
			s := err.Error()
			if i := strings.LastIndex(s, ": "); i >= 0 {
				return s[i+2:]
			}
			return s
		}
		err = next
	}
}
