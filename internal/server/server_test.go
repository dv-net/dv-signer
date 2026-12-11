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
	"strings"
	"testing"
	"time"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	"connectrpc.com/connect"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/api/signer/v1/signerv1connect"
	"github.com/dv-net/mx/logger"

	"github.com/dv-net/dv-signer/internal/audit"
	"github.com/dv-net/dv-signer/internal/audit/audittest"
	"github.com/dv-net/dv-signer/internal/config"
	"github.com/dv-net/dv-signer/internal/handler"
	"github.com/dv-net/dv-signer/internal/keys"
	"github.com/dv-net/dv-signer/internal/migrate"
	"github.com/dv-net/dv-signer/internal/policy"
	"github.com/dv-net/dv-signer/internal/sign"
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

type fixture struct {
	t          *testing.T
	serverCA   *ca
	clientCA   *ca
	processing tls.Certificate
	monitoring tls.Certificate
	stranger   tls.Certificate // issued by the client CA but not pinned
	addr       string
	socket     string
	audit      *audit.Log
	logBuf     *audittest.CaptureBuffer
}

func start(t *testing.T, mutate func(*config.Server)) *fixture {
	t.Helper()
	return startOpts(t, mutate, nil)
}

func startWithAuditor(t *testing.T, a Auditor) *fixture {
	t.Helper()
	return startOpts(t, nil, a)
}

func startOpts(t *testing.T, mutate func(*config.Server), auditor Auditor) *fixture {
	t.Helper()
	capLog, logBuf := audittest.CaptureLogger()
	dir := t.TempDir()

	f := &fixture{t: t, logBuf: logBuf, serverCA: newCA(t, "server-ca"), clientCA: newCA(t, "client-ca")}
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

	db, err := storage.Open(filepath.Join(dir, "db"), 8, capLog)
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

	ks := keys.New(db, v, capLog, keys.Options{Networks: keys.Networks{Enabled: []string{"btc", "evm", "ton"}, EVMChainIDs: []uint64{1, 56}}})
	pol := policy.New(db, v, ks, capLog, policy.Options{Issuer: "DVMerchant", MaxFailures: 5, Lockout: time.Minute, ApprovalTTL: time.Hour})
	hd := handler.Deps{
		Vault: v, Keys: ks, Sign: sign.New(ks, pol, capLog, sign.Options{EVMChainIDs: []uint64{1, 56}}), Policy: pol, Migrate: migrate.New(db, ks, pol),
		DB: db, ExportInterval: time.Hour, BackupDir: filepath.Join(dir, "backup"), EVMChainIDs: []uint64{1, 56}, Version: "test",
		Reencrypt: func(tx *storage.Txn, rw vault.Rewrap) (int, error) {
			a, err := keys.Reencrypt(tx, rw)
			if err != nil {
				return 0, err
			}
			b, err := policy.Reencrypt(tx, rw)
			return a + b, err
		},
	}
	f.audit = audit.New(db, capLog, nil)
	if auditor == nil {
		auditor = f.audit
	}
	s, err := New(conf, capLog, Handlers{Signer: handler.NewSigner(hd), Admin: handler.NewAdmin(hd)}, auditor)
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
	_, err := f.signer(&f.processing).SignTON(ctx, connect.NewRequest(&signerv1.SignTONRequest{}))
	wantCode(t, err, connect.CodeUnimplemented)
	_, err = f.signer(&f.processing).CreateKey(ctx, connect.NewRequest(&signerv1.CreateKeyRequest{}))
	wantCode(t, err, connect.CodeInvalidArgument) // allowed, but the request is empty

	// AdminService is not routed on TCP at all: 404, which connect reports as Unimplemented
	adminOverTCP := signerv1connect.NewAdminServiceClient(f.tcpClient(&f.processing, nil), "https://"+f.addr)
	_, err = adminOverTCP.Lock(ctx, connect.NewRequest(&signerv1.LockRequest{}))
	wantCode(t, err, connect.CodeUnimplemented)
	_, err = adminOverTCP.Init(ctx, connect.NewRequest(&signerv1.InitRequest{MasterPassword: bytes.Clone(masterPassword)}))
	wantCode(t, err, connect.CodeUnimplemented)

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

	// net/http reports the refused handshakes in the structured log, not on stderr
	deadline := time.Now().Add(2 * time.Second)
	for !bytes.Contains(f.logBuf.Bytes(), []byte("client certificate is not pinned")) {
		if time.Now().After(deadline) {
			t.Fatalf("refused handshake not in the structured log: %s", f.logBuf.Bytes())
		}
		time.Sleep(10 * time.Millisecond)
	}
	for line := range bytes.Lines(f.logBuf.Bytes()) {
		if bytes.Contains(line, []byte("not pinned")) && !bytes.HasPrefix(bytes.TrimSpace(line), []byte("{")) {
			t.Fatalf("not a JSON line: %s", line)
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

// Every AdminService method is absent on TCP, for every TCP client; the same
// paths work on the admin socket.
func TestNoAdminServiceOverTCP(t *testing.T) {
	f := start(t, nil)
	methods := signerv1.File_signer_v1_admin_proto.Services().ByName("AdminService").Methods()
	if methods.Len() == 0 {
		t.Fatal("no admin methods")
	}
	for _, cert := range []*tls.Certificate{&f.processing, &f.monitoring} {
		hc := f.tcpClient(cert, nil)
		for i := range methods.Len() {
			path := "/" + signerv1connect.AdminServiceName + "/" + string(methods.Get(i).Name())
			req, err := http.NewRequest(http.MethodPost, "https://"+f.addr+path, bytes.NewReader(nil))
			if err != nil {
				t.Fatal(err)
			}
			req.Header.Set("Content-Type", "application/proto")
			resp, err := hc.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			_ = resp.Body.Close()
			if resp.StatusCode != http.StatusNotFound {
				t.Fatalf("%s over TCP: status %d, want 404", path, resp.StatusCode)
			}
		}
	}

	// the same service works on the socket (ListKeys needs an unlocked vault)
	_, err := f.admin().ListKeys(context.Background(), connect.NewRequest(&signerv1.ListKeysRequest{}))
	if code := connect.CodeOf(err); code == connect.CodeUnimplemented || code == connect.CodePermissionDenied {
		t.Fatalf("admin over the socket: %v", err)
	}
}

// ROLE_ADMIN is refused off the socket even if the transport ever assigned it.
func TestAdminRoleOnlyOnSocket(t *testing.T) {
	a := newAuthInterceptor(logger.ForTests(t), brokenAuditor{}, 100)
	called := false
	next := a.WrapUnary(func(context.Context, connect.AnyRequest) (connect.AnyResponse, error) {
		called = true
		return connect.NewResponse(&signerv1.LockResponse{}), nil
	})
	req := connect.NewRequest(&signerv1.LockRequest{})
	ctx := withPeer(context.Background(), Peer{Name: "x", Role: signerv1.Role_ROLE_ADMIN, Transport: transportTCP})
	_, err := next(ctx, req)
	wantCode(t, err, connect.CodePermissionDenied)
	if called || !strings.Contains(err.Error(), "admin socket") {
		t.Fatalf("admin role over tcp: called %v, %v", called, err)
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

func TestCreateKeyOverTCP(t *testing.T) {
	f := start(t, nil)
	ctx := context.Background()
	p := f.signer(&f.processing)

	req := &signerv1.CreateKeyRequest{
		IdempotencyKey: "owner-1",
		OwnerRef:       "store-1",
		Source:         &signerv1.CreateKeyRequest_Generate{Generate: &signerv1.GenerateKey{}},
	}
	_, err := p.CreateKey(ctx, connect.NewRequest(req))
	wantCode(t, err, connect.CodeFailedPrecondition) // vault not initialized

	if _, err := f.admin().Init(ctx, connect.NewRequest(&signerv1.InitRequest{MasterPassword: bytes.Clone(masterPassword)})); err != nil {
		t.Fatal(err)
	}
	resp, err := p.CreateKey(ctx, connect.NewRequest(req))
	if err != nil {
		t.Fatal(err)
	}
	// btc (4 types) + evm; ton has no account key
	if len(resp.Msg.AccountPublicKeys) != 5 {
		t.Fatalf("%d account keys", len(resp.Msg.AccountPublicKeys))
	}

	// Public data is served while locked, signing material is not.
	if _, err := f.admin().Lock(ctx, connect.NewRequest(&signerv1.LockRequest{})); err != nil {
		t.Fatal(err)
	}
	acc, err := p.GetAccountPublicKeys(ctx, connect.NewRequest(&signerv1.GetAccountPublicKeysRequest{KeyId: resp.Msg.KeyId}))
	if err != nil || len(acc.Msg.AccountPublicKeys) != 5 || len(acc.Msg.IdentityFingerprint) != 64 {
		t.Fatalf("account keys while locked: %v", err)
	}
	_, err = p.DeriveAddresses(ctx, connect.NewRequest(&signerv1.DeriveAddressesRequest{
		KeyId: resp.Msg.KeyId, Derivations: []*signerv1.Derivation{{Chain: signerv1.Chain_CHAIN_TON}},
	}))
	wantCode(t, err, connect.CodeFailedPrecondition)

	_, err = p.GetAccountPublicKeys(ctx, connect.NewRequest(&signerv1.GetAccountPublicKeysRequest{KeyId: "nope"}))
	wantCode(t, err, connect.CodeNotFound)

	// monitoring can not create keys
	_, err = f.signer(&f.monitoring).CreateKey(ctx, connect.NewRequest(req))
	wantCode(t, err, connect.CodePermissionDenied)
}

func TestSignEVMPolicyViolationDetail(t *testing.T) {
	f := start(t, nil)
	ctx := context.Background()
	if _, err := f.admin().Init(ctx, connect.NewRequest(&signerv1.InitRequest{MasterPassword: bytes.Clone(masterPassword)})); err != nil {
		t.Fatal(err)
	}
	p := f.signer(&f.processing)
	k, err := p.CreateKey(ctx, connect.NewRequest(&signerv1.CreateKeyRequest{
		IdempotencyKey: "o", OwnerRef: "s",
		Source: &signerv1.CreateKeyRequest_Generate{Generate: &signerv1.GenerateKey{}},
	}))
	if err != nil {
		t.Fatal(err)
	}

	to := common.HexToAddress("0x9999999999999999999999999999999999999999")
	raw, _ := types.NewTx(&types.DynamicFeeTx{ChainID: big.NewInt(1), Gas: 21000, GasFeeCap: big.NewInt(1), GasTipCap: big.NewInt(1), To: &to, Value: big.NewInt(1)}).MarshalBinary()
	_, err = p.SignEVM(ctx, connect.NewRequest(&signerv1.SignEVMRequest{
		Ctx: &signerv1.SignContext{KeyId: k.Msg.KeyId}, ChainId: 1, Sequence: 1, UnsignedTx: raw,
	}))
	wantCode(t, err, connect.CodePermissionDenied)

	var ce *connect.Error
	if !errors.As(err, &ce) {
		t.Fatal(err)
	}
	var found bool
	for _, d := range ce.Details() {
		v, derr := d.Value()
		if pv, ok := v.(*signerv1.PolicyViolation); derr == nil && ok {
			found = pv.Rule == "withdrawal.not_approved"
		}
	}
	if !found {
		t.Fatalf("no PolicyViolation detail with the rule in %v", err)
	}
}

func TestTOTPEnrollmentRoles(t *testing.T) {
	f := start(t, nil)
	ctx := context.Background()
	if _, err := f.admin().Init(ctx, connect.NewRequest(&signerv1.InitRequest{MasterPassword: bytes.Clone(masterPassword)})); err != nil {
		t.Fatal(err)
	}
	p := f.signer(&f.processing)
	k, err := p.CreateKey(ctx, connect.NewRequest(&signerv1.CreateKeyRequest{
		IdempotencyKey: "o", OwnerRef: "s", Source: &signerv1.CreateKeyRequest_Generate{Generate: &signerv1.GenerateKey{}},
	}))
	if err != nil {
		t.Fatal(err)
	}

	e, err := p.EnrollTOTP(ctx, connect.NewRequest(&signerv1.EnrollTOTPRequest{KeyId: k.Msg.KeyId, AccountName: "store"}))
	if err != nil || !bytes.HasPrefix(e.Msg.OtpauthUri, []byte("otpauth://totp/DVMerchant:store?secret=")) {
		t.Fatalf("enroll: %v", err)
	}
	_, err = p.ConfirmTOTP(ctx, connect.NewRequest(&signerv1.ConfirmTOTPRequest{KeyId: k.Msg.KeyId, TotpCode: []byte("abc")}))
	wantCode(t, err, connect.CodeInvalidArgument)

	// Processing can not reset TOTP; the admin socket can.
	adminOverTCP := signerv1connect.NewAdminServiceClient(f.tcpClient(&f.processing, nil), "https://"+f.addr)
	_, err = adminOverTCP.ResetTOTP(ctx, connect.NewRequest(&signerv1.ResetTOTPRequest{KeyId: k.Msg.KeyId}))
	wantCode(t, err, connect.CodeUnimplemented) // not routed on TCP
	if _, err := f.admin().ResetTOTP(ctx, connect.NewRequest(&signerv1.ResetTOTPRequest{KeyId: k.Msg.KeyId})); err != nil {
		t.Fatal(err)
	}

	// Approvals and cold lists need a confirmed TOTP: a policy refusal, not
	// FailedPrecondition (that one means a locked vault).
	_, err = p.AttestColdWallets(ctx, connect.NewRequest(&signerv1.AttestColdWalletsRequest{
		KeyId: k.Msg.KeyId, Chain: signerv1.Chain_CHAIN_EVM, TotpCode: []byte("123456"),
	}))
	wantCode(t, err, connect.CodePermissionDenied)
	if rule := violationRule(err); rule != "totp.not_enrolled" {
		t.Fatalf("rule %q", rule)
	}

	st, err := p.GetTOTPStatus(ctx, connect.NewRequest(&signerv1.GetTOTPStatusRequest{KeyId: k.Msg.KeyId}))
	if err != nil || st.Msg.State != signerv1.TOTPState_TOTP_STATE_NONE {
		t.Fatalf("status after reset: %v %v", st, err)
	}
	_, err = p.VerifyTOTP(ctx, connect.NewRequest(&signerv1.VerifyTOTPRequest{KeyId: k.Msg.KeyId, TotpCode: []byte("123456")}))
	wantCode(t, err, connect.CodePermissionDenied)
}

func violationRule(err error) string {
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return ""
	}
	for _, d := range ce.Details() {
		if m, derr := d.Value(); derr == nil {
			if pv, ok := m.(*signerv1.PolicyViolation); ok {
				return pv.Rule
			}
		}
	}
	return ""
}
