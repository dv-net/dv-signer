package server

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"net"
	"net/http"
	"slices"
	"strconv"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/auth"
	"github.com/dv-net/dv-signer/internal/clients"
)

// Peer is the authenticated caller of a request (internal/auth).
type Peer = auth.Peer

const (
	transportTCP  = "tcp"
	transportUnix = "unix"
)

func withPeer(ctx context.Context, p Peer) context.Context { return auth.WithPeer(ctx, p) }

// PeerFrom returns the caller set by the transport middleware.
func PeerFrom(ctx context.Context) (Peer, bool) { return auth.PeerFrom(ctx) }

// spkiPin is hex sha256 of the certificate SubjectPublicKeyInfo (DER).
func spkiPin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// tcpPeer resolves the caller from the client certificate pin. A registered pin
// gets its role; an unknown one gets ROLE_JOINING while a join token is open
// (all of them share the name "joining", so one rate limit applies), else 401:
// the window may have closed after the handshake.
func tcpPeer(reg *clients.Registry, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return
		}
		pin := spkiPin(r.TLS.PeerCertificates[0])
		p := Peer{Pin: pin, Transport: transportTCP}
		if c, ok := reg.Lookup(pin); ok {
			p.Name, p.Role = c.Name, c.Role
		} else if reg.JoinOpen() {
			p.Name, p.Role = "joining", signerv1.Role_ROLE_JOINING
		} else {
			http.Error(w, "unknown client", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(withPeer(r.Context(), p)))
	})
}

type credKey struct{}

// unixConnContext stores the peer credentials of an admin socket connection.
func unixConnContext(ctx context.Context, c net.Conn) context.Context {
	uid, err := peerUID(c)
	if err != nil {
		return ctx // no credentials: the middleware rejects the request
	}
	return context.WithValue(ctx, credKey{}, uid)
}

// unixPeer grants ROLE_ADMIN to peers whose uid is in adminUIDs; others get
// ROLE_UNSPECIFIED, which no method allows.
func unixPeer(adminUIDs []uint32, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uid, ok := r.Context().Value(credKey{}).(uint32)
		if !ok {
			http.Error(w, "peer credentials unavailable", http.StatusUnauthorized)
			return
		}
		p := Peer{Name: "uid:" + strconv.FormatUint(uint64(uid), 10), Transport: transportUnix}
		if slices.Contains(adminUIDs, uid) {
			p.Role = signerv1.Role_ROLE_ADMIN
		}
		next.ServeHTTP(w, r.WithContext(withPeer(r.Context(), p)))
	})
}
