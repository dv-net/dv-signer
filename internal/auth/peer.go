package auth

import (
	"context"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
)

// Peer is the authenticated caller of a request, set by the transport
// (internal/server) and read by the interceptor and handlers.
type Peer struct {
	// Client name (TCP), "joining" for an unregistered client during an open
	// join window, or "uid:<n>" (admin socket).
	Name string
	Role signerv1.Role
	// "tcp" or "unix".
	Transport string
	// Hex SPKI pin of the TLS client certificate; empty on the admin socket.
	Pin string
}

type peerKey struct{}

// WithPeer stores the caller in ctx.
func WithPeer(ctx context.Context, p Peer) context.Context {
	return context.WithValue(ctx, peerKey{}, p)
}

// PeerFrom returns the caller set by the transport middleware.
func PeerFrom(ctx context.Context) (Peer, bool) {
	p, ok := ctx.Value(peerKey{}).(Peer)
	return p, ok
}
