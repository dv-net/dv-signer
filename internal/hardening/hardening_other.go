//go:build !linux

package hardening

import "errors"

// The signer runs on Linux only: protections can not be applied elsewhere,
// and running without them is not allowed.
var errUnsupported = errors.New("process hardening is implemented for linux only")

func Apply() error { return errUnsupported }

func Check() error { return errUnsupported }
