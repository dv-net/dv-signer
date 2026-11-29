package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/api/signer/v1/signerv1connect"
	"github.com/dv-net/dv-signer/internal/config"
	"github.com/dv-net/dv-signer/internal/storage"
	"github.com/dv-net/dv-signer/internal/vault"
)

// ----- test PKI -----

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

var serial int64

func newCA(t *testing.T, name string) *ca {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial++
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &ca{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func (c *ca) issue(t *testing.T, name string, server bool) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	serial++
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	if server {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

func writePEM(t *testing.T, dir string, c tls.Certificate) (certFile, keyFile string) {
	t.Helper()
	certFile = filepath.Join(dir, c.Leaf.Subject.CommonName+".pem")
	keyFile = filepath.Join(dir, c.Leaf.Subject.CommonName+".key")
	kder, err := x509.MarshalECPrivateKey(c.PrivateKey.(*ecdsa.PrivateKey))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Certificate[0]}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kder}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certFile, keyFile
}

// ----- test server -----

type nopLog struct{}

func (nopLog) Debugw(string, ...any) {}
func (nopLog) Infow(string, ...any)  {}
func (nopLog) Warnw(string, ...any)  {}
func (nopLog) Errorw(string, ...any) {}

type fixture struct {
	t          *testing.T
	serverCA   *ca
	clientCA   *ca
	processing tls.Certificate
	monitoring tls.Certificate
	stranger   tls.Certificate // issued by the client CA but not pinned
	addr       string
	socket     string
}

func start(t *testing.T, mutate func(*config.Server)) *fixture {
	t.Helper()
	dir := t.TempDir()

	f := &fixture{t: t, serverCA: newCA(t, "server-ca"), clientCA: newCA(t, "client-ca")}
	srvCert := f.serverCA.issue(t, "server", true)
	f.processing = f.clientCA.issue(t, "processing", false)
	f.monitoring = f.clientCA.issue(t, "monitoring", false)
	f.stranger = f.clientCA.issue(t, "stranger", false)

	certFile, keyFile := writePEM(t, dir, srvCert)
	caFile := filepath.Join(dir, "clients-ca.pem")
	if err := os.WriteFile(caFile, f.clientCA.pem, 0o600); err != nil {
		t.Fatal(err)
	}

	// Short path: unix socket paths are limited to ~108 bytes.
	sockDir, err := os.MkdirTemp("", "dvs")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(sockDir) })
	f.socket = filepath.Join(sockDir, "a.sock")

	conf := config.Server{
		Listen:       "127.0.0.1:0",
		CertFile:     certFile,
		KeyFile:      keyFile,
		ClientCAFile: caFile,
		Clients: []config.Client{
			{Name: "processing", Role: "processing", Pin: spkiPin(f.processing.Leaf)},
			{Name: "monitoring", Role: "monitoring", Pin: spkiPin(f.monitoring.Leaf)},
		},
		AdminSocket:     f.socket,
		AdminUIDs:       []uint32{uint32(os.Getuid())}, //nolint:gosec
		ReadTimeout:     5 * time.Second,
		WriteTimeout:    5 * time.Second,
		MaxRequestBytes: 1 << 20,
		RateLimitRPS:    1000,
	}
	if mutate != nil {
		mutate(&conf)
	}

	db, err := storage.Open(filepath.Join(dir, "db"), 8)
	if err != nil {
		t.Fatal(err)
	}
	v, err := vault.New(db, vault.Options{
		InitParams:        vault.Params{MemoryKiB: 8 * 1024, Time: 1, Threads: 1},
		MaxUnlockAttempts: 3,
		UnlockCooldown:    time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}

	s, err := New(conf, Deps{
		Vault: v, DB: db, BackupDir: filepath.Join(dir, "backup"),
		EVMChainIDs: []uint64{1, 56}, Version: "test", Log: nopLog{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Listen(); err != nil {
		t.Fatal(err)
	}
	f.addr = s.TCPAddr().String()

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- s.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
		v.Close()
		_ = db.Close()
	})
	return f
}

func (f *fixture) tcpClient(cert *tls.Certificate, mutate func(*tls.Config)) *http.Client {
	roots := x509.NewCertPool()
	roots.AddCert(f.serverCA.cert)
	tc := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	if cert != nil {
		tc.Certificates = []tls.Certificate{*cert}
	}
	if mutate != nil {
		mutate(tc)
	}
	return &http.Client{Transport: &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: true}, Timeout: 10 * time.Second}
}

func (f *fixture) signer(cert *tls.Certificate) signerv1connect.SignerServiceClient {
	return signerv1connect.NewSignerServiceClient(f.tcpClient(cert, nil), "https://"+f.addr)
}

func (f *fixture) unixHTTP() *http.Client {
	return &http.Client{Transport: &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "unix", f.socket)
		},
	}, Timeout: 30 * time.Second}
}

func (f *fixture) admin() signerv1connect.AdminServiceClient {
	return signerv1connect.NewAdminServiceClient(f.unixHTTP(), "http://dv-signer")
}

func (f *fixture) adminStatus() signerv1connect.SignerServiceClient {
	return signerv1connect.NewSignerServiceClient(f.unixHTTP(), "http://dv-signer")
}

func wantCode(t *testing.T, err error, code connect.Code) {
	t.Helper()
	if connect.CodeOf(err) != code {
		t.Fatalf("got %v (%s), want %s", err, connect.CodeOf(err), code)
	}
}

var masterPassword = []byte("correct horse battery staple")

// ----- tests -----

func TestVaultLifecycleOverSocket(t *testing.T) {
	f := start(t, nil)
	ctx := context.Background()

	st, err := f.signer(&f.processing).Status(ctx, connect.NewRequest(&signerv1.StatusRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if st.Msg.State != signerv1.VaultState_VAULT_STATE_UNINITIALIZED || st.Msg.Version != "test" || len(st.Msg.EvmChainIds) != 2 {
		t.Fatalf("status %+v", st.Msg)
	}

	init, err := f.admin().Init(ctx, connect.NewRequest(&signerv1.InitRequest{MasterPassword: bytes.Clone(masterPassword)}))
	if err != nil {
		t.Fatal(err)
	}
	if len(init.Msg.IdentityFingerprint) != 64 {
		t.Fatalf("fingerprint %q", init.Msg.IdentityFingerprint)
	}
	_, err = f.admin().Init(ctx, connect.NewRequest(&signerv1.InitRequest{MasterPassword: bytes.Clone(masterPassword)}))
	wantCode(t, err, connect.CodeFailedPrecondition)

	// Admin may read status over the socket.
	st, err = f.adminStatus().Status(ctx, connect.NewRequest(&signerv1.StatusRequest{}))
	if err != nil || st.Msg.State != signerv1.VaultState_VAULT_STATE_UNLOCKED {
		t.Fatalf("admin status: %+v, %v", st, err)
	}

	if _, err := f.admin().Lock(ctx, connect.NewRequest(&signerv1.LockRequest{})); err != nil {
		t.Fatal(err)
	}

	u, err := f.admin().Unlock(ctx, connect.NewRequest(&signerv1.UnlockRequest{MasterPassword: []byte("wrong password, long enough")}))
	if err != nil {
		t.Fatal(err)
	}
	if u.Msg.State != signerv1.VaultState_VAULT_STATE_LOCKED || u.Msg.AttemptsLeft != 2 {
		t.Fatalf("wrong password: %+v", u.Msg)
	}
	u, err = f.admin().Unlock(ctx, connect.NewRequest(&signerv1.UnlockRequest{MasterPassword: bytes.Clone(masterPassword)}))
	if err != nil || u.Msg.State != signerv1.VaultState_VAULT_STATE_UNLOCKED {
		t.Fatalf("unlock: %+v, %v", u, err)
	}

	b, err := f.admin().Backup(ctx, connect.NewRequest(&signerv1.BackupRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(b.Msg.Path); err != nil {
		t.Fatalf("backup dir: %v", err)
	}

	_, err = f.admin().Init(ctx, connect.NewRequest(&signerv1.InitRequest{MasterPassword: bytes.Clone(masterPassword), RecoveryShares: 3, RecoveryThreshold: 2}))
	wantCode(t, err, connect.CodeUnimplemented)
}

func TestRolesOverTCP(t *testing.T) {
	f := start(t, nil)
	ctx := context.Background()

	// processing: Status and signing methods (not implemented yet), never admin.
	if _, err := f.signer(&f.processing).Status(ctx, connect.NewRequest(&signerv1.StatusRequest{})); err != nil {
		t.Fatal(err)
	}
	_, err := f.signer(&f.processing).CreateKey(ctx, connect.NewRequest(&signerv1.CreateKeyRequest{}))
	wantCode(t, err, connect.CodeUnimplemented)

	adminOverTCP := signerv1connect.NewAdminServiceClient(f.tcpClient(&f.processing, nil), "https://"+f.addr)
	_, err = adminOverTCP.Lock(ctx, connect.NewRequest(&signerv1.LockRequest{}))
	wantCode(t, err, connect.CodePermissionDenied)
	_, err = adminOverTCP.Init(ctx, connect.NewRequest(&signerv1.InitRequest{MasterPassword: bytes.Clone(masterPassword)}))
	wantCode(t, err, connect.CodePermissionDenied)

	// monitoring: Status only.
	if _, err := f.signer(&f.monitoring).Status(ctx, connect.NewRequest(&signerv1.StatusRequest{})); err != nil {
		t.Fatal(err)
	}
	_, err = f.signer(&f.monitoring).CreateKey(ctx, connect.NewRequest(&signerv1.CreateKeyRequest{}))
	wantCode(t, err, connect.CodePermissionDenied)
}

func TestTLSRejects(t *testing.T) {
	f := start(t, nil)
	ctx := context.Background()
	otherCA := newCA(t, "other-ca")
	foreign := otherCA.issue(t, "foreign", false)

	cases := map[string]*http.Client{
		"no client certificate":        f.tcpClient(nil, nil),
		"CA-issued but not pinned":     f.tcpClient(&f.stranger, nil),
		"certificate of another CA":    f.tcpClient(&foreign, nil),
		"TLS 1.2 with a pinned client": f.tcpClient(&f.processing, func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 }),
	}
	for name, hc := range cases {
		c := signerv1connect.NewSignerServiceClient(hc, "https://"+f.addr)
		if _, err := c.Status(ctx, connect.NewRequest(&signerv1.StatusRequest{})); err == nil {
			t.Errorf("%s: request succeeded", name)
		}
	}
}

func TestSocketUIDNotAllowed(t *testing.T) {
	f := start(t, func(c *config.Server) { c.AdminUIDs = []uint32{uint32(os.Getuid()) + 1} }) //nolint:gosec
	ctx := context.Background()

	_, err := f.admin().Lock(ctx, connect.NewRequest(&signerv1.LockRequest{}))
	wantCode(t, err, connect.CodePermissionDenied)
	_, err = f.adminStatus().Status(ctx, connect.NewRequest(&signerv1.StatusRequest{}))
	wantCode(t, err, connect.CodePermissionDenied)

	info, err := os.Stat(f.socket)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o660 {
		t.Errorf("socket mode %o, want 660", info.Mode().Perm())
	}
}

func TestOnlyBinaryProto(t *testing.T) {
	f := start(t, nil)
	hc := f.unixHTTP()

	for name, req := range map[string]func() *http.Request{
		"json": func() *http.Request {
			r, _ := http.NewRequest(http.MethodPost, "http://dv-signer"+signerv1connect.SignerServiceStatusProcedure, bytes.NewReader([]byte("{}")))
			r.Header.Set("Content-Type", "application/json")
			return r
		},
		"get": func() *http.Request {
			r, _ := http.NewRequest(http.MethodGet, "http://dv-signer"+signerv1connect.SignerServiceStatusProcedure+"?encoding=proto&message=", nil)
			return r
		},
	} {
		resp, err := hc.Do(req())
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			t.Errorf("%s: accepted", name)
		}
	}

	// A JSON client fails, the default binary client works.
	jsonClient := signerv1connect.NewSignerServiceClient(hc, "http://dv-signer", connect.WithProtoJSON())
	if _, err := jsonClient.Status(context.Background(), connect.NewRequest(&signerv1.StatusRequest{})); err == nil {
		t.Error("JSON codec must be rejected")
	}
	if _, err := f.adminStatus().Status(context.Background(), connect.NewRequest(&signerv1.StatusRequest{})); err != nil {
		t.Fatal(err)
	}
}

func TestRateLimit(t *testing.T) {
	f := start(t, func(c *config.Server) { c.RateLimitRPS = 1 })
	c := f.signer(&f.monitoring)
	ctx := context.Background()

	var limited bool
	for range 5 {
		_, err := c.Status(ctx, connect.NewRequest(&signerv1.StatusRequest{}))
		if connect.CodeOf(err) == connect.CodeResourceExhausted {
			limited = true
			break
		}
	}
	if !limited {
		t.Fatal("rate limit was not applied")
	}
	// Limits are per client: processing is not affected.
	if _, err := f.signer(&f.processing).Status(ctx, connect.NewRequest(&signerv1.StatusRequest{})); err != nil {
		t.Fatal(err)
	}
}

func TestAdminRoleRejectedInTCPClients(t *testing.T) {
	_, err := clientMap([]config.Client{{Name: "x", Role: "admin", Pin: "00"}})
	if err == nil {
		t.Fatal("admin role in server.clients must be rejected")
	}
}

func TestStaleSocketAndForeignFile(t *testing.T) {
	dir, err := os.MkdirTemp("", "dvs")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()

	p := filepath.Join(dir, "f")
	if err := os.WriteFile(p, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := listenUnix(p, ""); err == nil {
		t.Fatal("a regular file at the socket path must not be removed")
	}

	s := filepath.Join(dir, "s")
	ln, err := net.Listen("unix", s)
	if err != nil {
		t.Fatal(err)
	}
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	_ = ln.Close() // leaves a stale socket file
	ln2, err := listenUnix(s, "")
	if err != nil {
		t.Fatalf("stale socket: %v", err)
	}
	_ = ln2.Close()
	if _, err := os.Stat(s); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("socket file must be removed on close: %v", err)
	}
}
