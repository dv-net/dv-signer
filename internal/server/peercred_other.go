//go:build !linux

package server

import (
	"errors"
	"net"
)

func peerUID(net.Conn) (uint32, error) {
	return 0, errors.New("SO_PEERCRED is implemented for linux only")
}
