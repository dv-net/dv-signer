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
)

// Peer is the authenticated caller of a request.
type Peer struct {
	// Client name from config (TCP) or "uid:<n>" (admin socket).
	Name string
	Role signerv1.Role
	// "tcp" or "unix".
	Transport string
}

const (
	transportTCP  = "tcp"
	transportUnix = "unix"
)

type peerKey struct{}

func withPeer(ctx context.Context, p Peer) context.Context {
	return context.WithValue(ctx, peerKey{}, p)
}

// PeerFrom returns the caller set by the transport middleware.
func PeerFrom(ctx context.Context) (Peer, bool) {
	p, ok := ctx.Value(peerKey{}).(Peer)
	return p, ok
}

// spkiPin is hex sha256 of the certificate SubjectPublicKeyInfo (DER).
func spkiPin(cert *x509.Certificate) string {
	sum := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
	return hex.EncodeToString(sum[:])
}

// tcpPeer resolves the caller from the verified client certificate. TLS
// already rejected unknown pins in VerifyConnection; this only maps to a role.
func tcpPeer(clients map[string]clientInfo, next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "client certificate required", http.StatusUnauthorized)
			return
		}
		c, ok := clients[spkiPin(r.TLS.PeerCertificates[0])]
		if !ok {
			http.Error(w, "unknown client", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(withPeer(r.Context(), Peer{Name: c.name, Role: c.role, Transport: transportTCP})))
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
