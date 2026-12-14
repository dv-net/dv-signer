// Package server is the transport of SignerService and AdminService (handlers
// are in internal/handler).
//
//   - TCP (server.listen): TLS 1.3, client certificate required and trusted
//     only by its SPKI pin (no CA); name and role from the client registry
//     (server.clients in config or joined with a join code).
//   - unix socket (server.admin_socket): no TLS; the peer uid (SO_PEERCRED) in
//     server.admin_uids gets ROLE_ADMIN. Admin never exists on TCP.
//
// TCP serves SignerService only: AdminService is not routed there at all. The
// socket serves both. The auth interceptor decides per method from the
// (signer.v1.allowed_roles) option and refuses ROLE_ADMIN off the socket. Only
// binary protobuf over POST is accepted, no reflection.
package server

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	stdlog "log"
	"net"
	"net/http"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
	"time"

	"connectrpc.com/connect"
	"github.com/dv-net/mx/logger"

	"github.com/dv-net/dv-signer/api/signer/v1/signerv1connect"
	"github.com/dv-net/dv-signer/internal/clients"
	"github.com/dv-net/dv-signer/internal/config"
)

const shutdownTimeout = 10 * time.Second

// Handlers are the RPC implementations served on both listeners.
type Handlers struct {
	Signer signerv1connect.SignerServiceHandler
	Admin  signerv1connect.AdminServiceHandler
}

// Server owns both listeners.
type Server struct {
	conf config.Server
	log  logger.Logger

	tcp  *http.Server
	unix *http.Server

	tcpLn  net.Listener
	unixLn net.Listener
}

// New builds the TLS configuration and mounts the handlers behind the auth
// interceptor; Listen opens the sockets.
func New(conf config.Server, log logger.Logger, h Handlers, auditor Auditor, reg *clients.Registry) (*Server, error) {
	if log == nil || h.Signer == nil || h.Admin == nil || auditor == nil || reg == nil {
		return nil, errors.New("server: logger, both handlers, the audit log and the client registry are required")
	}
	tlsConf, err := tlsConfig(conf, reg)
	if err != nil {
		return nil, err
	}

	interceptor := newAuthInterceptor(log, auditor, conf.RateLimitRPS)
	opts := []connect.HandlerOption{
		connect.WithInterceptors(interceptor),
		connect.WithReadMaxBytes(int(conf.MaxRequestBytes)),
	}

	// AdminService is never routed on TCP: its paths do not exist there (404), whatever
	// the roles say. The admin socket serves both services.
	tcpMux := http.NewServeMux()
	tcpMux.Handle(signerv1connect.NewSignerServiceHandler(h.Signer, opts...))
	tcpMux.Handle("/"+signerv1connect.AdminServiceName+"/", interceptor.adminNotRouted())
	unixMux := http.NewServeMux()
	unixMux.Handle(signerv1connect.NewSignerServiceHandler(h.Signer, opts...))
	unixMux.Handle(signerv1connect.NewAdminServiceHandler(h.Admin, opts...))

	s := &Server{conf: conf, log: log}

	s.tcp = &http.Server{
		Handler:           tcpPeer(reg, protoOnly(conf.MaxRequestBytes, tcpMux)),
		ErrorLog:          httpErrorLog(log, "tcp"),
		TLSConfig:         tlsConf,
		ReadHeaderTimeout: conf.ReadTimeout,
		ReadTimeout:       conf.ReadTimeout,
		WriteTimeout:      conf.WriteTimeout,
	}

	unixProtocols := new(http.Protocols)
	unixProtocols.SetHTTP1(true)
	unixProtocols.SetUnencryptedHTTP2(true) // gRPC clients over the socket
	s.unix = &http.Server{
		Handler:           unixPeer(conf.AdminUIDs, protoOnly(conf.MaxRequestBytes, unixMux)),
		ErrorLog:          httpErrorLog(log, "unix"),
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

// httpErrorLog sends net/http's own messages (TLS handshake failures, an unpinned
// client certificate, broken connections) to the structured log instead of stderr.
func httpErrorLog(log logger.Logger, transport string) *stdlog.Logger {
	return stdlog.New(httpLogWriter{log: log, transport: transport}, "", 0)
}

type httpLogWriter struct {
	log       logger.Logger
	transport string
}

func (w httpLogWriter) Write(p []byte) (int, error) {
	w.log.Warnw("http server", "transport", w.transport, "error", strings.TrimSpace(string(p)))
	return len(p), nil
}
