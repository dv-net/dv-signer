package server

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"os"
	"strings"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/config"
)

type clientInfo struct {
	name string
	role signerv1.Role
}

func clientMap(clients []config.Client) (map[string]clientInfo, error) {
	m := make(map[string]clientInfo, len(clients))
	for _, c := range clients {
		var role signerv1.Role
		switch c.Role {
		case "processing":
			role = signerv1.Role_ROLE_PROCESSING
		case "monitoring":
			role = signerv1.Role_ROLE_MONITORING
		default:
			// admin exists only on the unix socket
			return nil, fmt.Errorf("client %q: role %q is not allowed on TCP", c.Name, c.Role)
		}
		m[strings.ToLower(c.Pin)] = clientInfo{name: c.Name, role: role}
	}
	return m, nil
}

// tlsConfig: TLS 1.3 only, client certificate required and verified against
// the client CA, and its SPKI must be pinned in config. The CA alone is not
// enough: a certificate it issued for someone else is rejected.
func tlsConfig(c config.Server, clients map[string]clientInfo) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(c.CertFile, c.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("load server certificate: %w", err)
	}

	caPEM, err := os.ReadFile(c.ClientCAFile)
	if err != nil {
		return nil, fmt.Errorf("read client CA: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("client CA file has no certificates")
	}

	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{cert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
		NextProtos:   []string{"h2", "http/1.1"},
		VerifyConnection: func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("client certificate required")
			}
			if _, ok := clients[spkiPin(cs.PeerCertificates[0])]; !ok {
				return errors.New("client certificate is not pinned")
			}
			return nil
		},
	}, nil
}
