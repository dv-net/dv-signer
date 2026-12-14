package server

import (
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"fmt"

	"github.com/dv-net/dv-signer/internal/clients"
	"github.com/dv-net/dv-signer/internal/config"
)

// tlsConfig: TLS 1.3 only, a client certificate is required and trusted only
// by the SPKI pin of a registered client (internal/clients); there is no CA.
// The handshake itself proves that the client holds the key of the
// certificate. An unknown pin passes only while a join token is open, and
// then may call nothing but Join (ROLE_JOINING, see tcpPeer).
func tlsConfig(c config.Server, reg *clients.Registry) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load server certificate: %w", err)
	}

	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAnyClientCert,
		NextProtos:   []string{"h2", "http/1.1"},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("client certificate required")
			}
			if _, ok := reg.Lookup(spkiPin(cs.PeerCertificates[0])); ok || reg.JoinOpen() {
				return nil
			}
			return errors.New("client certificate is not pinned")
		},
	}, nil
}

// CertPin returns sha256 of the SubjectPublicKeyInfo of the server
// certificate: the pin clients verify the signer by.
func CertPin(certFile, keyFile string) ([]byte, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load server certificate: %w", err)
	}
	sum := sha256.Sum256(cert.Leaf.RawSubjectPublicKeyInfo)
	return sum[:], nil
}
