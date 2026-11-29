// Package server serves SignerService and AdminService.
//
//   - TCP (server.listen): TLS 1.3, client certificate required, verified by
//     the client CA and pinned by SPKI; role from config (processing, monitoring).
//   - unix socket (server.admin_socket): no TLS; the peer uid (SO_PEERCRED) in
//     server.admin_uids gets ROLE_ADMIN. Admin never exists on TCP.
//
// Both listeners serve the same handlers; the auth interceptor decides per
// method from the (signer.v1.allowed_roles) option. Only binary protobuf
// over POST is accepted, no reflection.
package server

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/user"
	"strconv"
	"sync"
	"time"

	"connectrpc.com/connect"

	"github.com/dv-net/dv-signer/api/signer/v1/signerv1connect"
	"github.com/dv-net/dv-signer/internal/config"
	"github.com/dv-net/dv-signer/internal/storage"
	"github.com/dv-net/dv-signer/internal/vault"
)

const shutdownTimeout = 10 * time.Second

// Deps are the services the handlers use.
type Deps struct {
	Vault       *vault.Vault
	DB          *storage.DB
	BackupDir   string
	EVMChainIDs []uint64
	Version     string
	Log         Logger
	Now         func() time.Time
}

// Server owns both listeners.
type Server struct {
	conf config.Server
	log  Logger

	tcp  *http.Server
	unix *http.Server

	tcpLn  net.Listener
	unixLn net.Listener
}

// New builds handlers and TLS configuration; Listen opens the sockets.
func New(conf config.Server, d Deps) (*Server, error) {
	if d.Now == nil {
		d.Now = time.Now
	}
	clients, err := clientMap(conf.Clients)
	if err != nil {
		return nil, err
	}
	tlsConf, err := tlsConfig(conf, clients)
	if err != nil {
		return nil, err
	}

	opts := []connect.HandlerOption{
		connect.WithInterceptors(newAuthInterceptor(d.Log, conf.RateLimitRPS)),
		connect.WithReadMaxBytes(int(conf.MaxRequestBytes)),
	}

	mux := http.NewServeMux()
	mux.Handle(signerv1connect.NewSignerServiceHandler(&signerHandler{
		vault:       d.Vault,
		version:     d.Version,
		evmChainIDs: d.EVMChainIDs,
	}, opts...))
	mux.Handle(signerv1connect.NewAdminServiceHandler(&adminHandler{
		vault:     d.Vault,
		db:        d.DB,
		backupDir: d.BackupDir,
		now:       d.Now,
	}, opts...))
	api := protoOnly(conf.MaxRequestBytes, mux)

	s := &Server{conf: conf, log: d.Log}

	s.tcp = &http.Server{
		Handler:           tcpPeer(clients, api),
		TLSConfig:         tlsConf,
		ReadHeaderTimeout: conf.ReadTimeout,
		ReadTimeout:       conf.ReadTimeout,
		WriteTimeout:      conf.WriteTimeout,
		ErrorLog:          nil,
	}

	unixProtocols := new(http.Protocols)
	unixProtocols.SetHTTP1(true)
	unixProtocols.SetUnencryptedHTTP2(true) // gRPC clients over the socket
	s.unix = &http.Server{
		Handler:           unixPeer(conf.AdminUIDs, api),
		ConnContext:       unixConnContext,
		Protocols:         unixProtocols,
		ReadHeaderTimeout: conf.ReadTimeout,
		ReadTimeout:       conf.ReadTimeout,
		WriteTimeout:      conf.WriteTimeout,
	}

	return s, nil
}

// Listen opens the TCP listener and the admin socket (mode 0660, group
// server.admin_group if set). A stale socket file from a previous run is removed;
// any other file at that path is an error.
func (s *Server) Listen() error {
	ln, err := net.Listen("tcp", s.conf.Listen)
	if err != nil {
		return fmt.Errorf("listen %s: %w", s.conf.Listen, err)
	}

	uln, err := listenUnix(s.conf.AdminSocket, s.conf.AdminGroup)
	if err != nil {
		_ = ln.Close()
		return err
	}

	s.tcpLn, s.unixLn = ln, uln
	return nil
}

// TCPAddr is the bound TCP address (useful with port 0).
func (s *Server) TCPAddr() net.Addr { return s.tcpLn.Addr() }

// Serve runs both listeners until ctx is done, then shuts down gracefully.
func (s *Server) Serve(ctx context.Context) error {
	if s.tcpLn == nil || s.unixLn == nil {
		return errors.New("server: Listen was not called")
	}
	s.log.Infow("listening", "tcp", s.tcpLn.Addr().String(), "admin_socket", s.conf.AdminSocket)

	errc := make(chan error, 2)
	var wg sync.WaitGroup
	wg.Go(func() {
		if err := s.tcp.ServeTLS(s.tcpLn, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- fmt.Errorf("tcp: %w", err)
		}
	})
	wg.Go(func() {
		if err := s.unix.Serve(s.unixLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
			errc <- fmt.Errorf("admin socket: %w", err)
		}
	})

	var serveErr error
	select {
	case <-ctx.Done():
	case serveErr = <-errc:
	}

	sctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	err := errors.Join(s.tcp.Shutdown(sctx), s.unix.Shutdown(sctx))
	wg.Wait()
	_ = os.Remove(s.conf.AdminSocket)

	return errors.Join(serveErr, err)
}

func listenUnix(path, group string) (net.Listener, error) {
	if info, err := os.Lstat(path); err == nil {
		if info.Mode().Type() != fs.ModeSocket {
			return nil, fmt.Errorf("admin socket path %s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, fmt.Errorf("remove stale admin socket: %w", err)
		}
	}

	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, fmt.Errorf("listen admin socket %s: %w", path, err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(true)

	if group != "" {
		g, err := user.LookupGroup(group)
		if err != nil {
			_ = ln.Close()
			return nil, fmt.Errorf("admin group %q: %w", group, err)
		}
		gid, err := strconv.Atoi(g.Gid)
		if err != nil {
			_ = ln.Close()
			return nil, fmt.Errorf("admin group %q: bad gid: %w", group, err)
		}
		if err := os.Chown(path, -1, gid); err != nil {
			_ = ln.Close()
			return nil, fmt.Errorf("chown admin socket: %w", err)
		}
	}
	if err := os.Chmod(path, 0o660); err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("chmod admin socket: %w", err)
	}
	return ln, nil
}
