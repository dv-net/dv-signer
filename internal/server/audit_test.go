package server

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net/url"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"google.golang.org/protobuf/proto"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/api/signer/v1/signerv1connect"
	"github.com/dv-net/dv-signer/internal/audit"
	"github.com/dv-net/dv-signer/internal/keys"
)

const testMnemonic = "legal winner thank year wave sausage worth useful legal winner thank yellow"

const migratedMnemonic = "letter advice cage absurd amount doctor acoustic avoid letter advice cage above"

// entryJSON is one audit log line; details are top-level keys.
type entryJSON map[string]any

func (e entryJSON) s(k string) string { v, _ := e[k].(string); return v }

func (f *fixture) auditEntries(t *testing.T) ([]entryJSON, []byte) {
	t.Helper()
	raw := f.logBuf.Bytes()
	var out []entryJSON
	for _, line := range bytes.Split(raw, []byte("\n")) {
		var m entryJSON
		if json.Unmarshal(line, &m) == nil && m["audit"] == true {
			out = append(out, m)
		}
	}
	rep, err := audit.Check(bytes.NewReader(raw))
	if err != nil || len(rep.Gaps) != 0 || len(rep.Backwards) != 0 || rep.Entries != uint64(len(out)) {
		t.Fatalf("audit sequence: %+v %v", rep, err)
	}
	return out, raw
}

func find(entries []entryJSON, method string, pred func(entryJSON) bool) entryJSON {
	for _, e := range entries {
		if strings.HasSuffix(e.s("method"), "/"+method) && (pred == nil || pred(e)) {
			return e
		}
	}
	return nil
}

// Drive every RPC that carries a secret through the real server, then check
// that none of the secrets reached the audit log, and that the details did.
func TestAuditHasDetailsAndNoSecrets(t *testing.T) {
	f := start(t, nil)
	ctx := context.Background()
	p := f.signer(&f.processing)
	newPw := []byte("another very long master password")

	if _, err := f.admin().Init(ctx, connect.NewRequest(&signerv1.InitRequest{MasterPassword: bytes.Clone(masterPassword)})); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin().Lock(ctx, connect.NewRequest(&signerv1.LockRequest{})); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin().Unlock(ctx, connect.NewRequest(&signerv1.UnlockRequest{MasterPassword: []byte("wrong but long password")})); err != nil {
		t.Fatal(err)
	}
	if _, err := f.admin().Unlock(ctx, connect.NewRequest(&signerv1.UnlockRequest{MasterPassword: bytes.Clone(masterPassword)})); err != nil {
		t.Fatal(err)
	}

	// Import a mnemonic sealed like the browser does.
	ik, err := p.GetImportKey(ctx, connect.NewRequest(&signerv1.GetImportKeyRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := ecdh.X25519().NewPublicKey(ik.Msg.PublicKey)
	hpub, _ := hpke.NewDHKEMPublicKey(pub)
	enc, sender, _ := hpke.NewSender(hpub, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte("dv-signer/import/v1"))
	pt, _ := proto.Marshal(&signerv1.ImportPayload{Mnemonic: []byte(testMnemonic), Passphrase: []byte("my secret passphrase")})
	blob, _ := sender.Seal(keys.ImportAAD(ik.Msg.ImportKeyId, "store-1"), pt)
	k, err := p.CreateKey(ctx, connect.NewRequest(&signerv1.CreateKeyRequest{
		IdempotencyKey: "idem-1", OwnerRef: "store-1",
		Source: &signerv1.CreateKeyRequest_ImportKey{ImportKey: &signerv1.ImportKey{ImportKeyId: ik.Msg.ImportKeyId, EncapsulatedKey: enc, SealedBlob: blob}},
	}))
	if err != nil {
		t.Fatal(err)
	}

	en, err := p.EnrollTOTP(ctx, connect.NewRequest(&signerv1.EnrollTOTPRequest{KeyId: k.Msg.KeyId, AccountName: "store"}))
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(string(en.Msg.OtpauthUri))
	totpSecret := u.Query().Get("secret")
	_, _ = p.ConfirmTOTP(ctx, connect.NewRequest(&signerv1.ConfirmTOTPRequest{KeyId: k.Msg.KeyId, TotpCode: []byte("999999")}))

	// A refused signature: hot -> external without approval.
	to := common.HexToAddress("0x9999999999999999999999999999999999999999")
	raw, _ := types.NewTx(&types.DynamicFeeTx{ChainID: big.NewInt(1), Gas: 21000, GasFeeCap: big.NewInt(1), GasTipCap: big.NewInt(1), To: &to, Value: big.NewInt(77)}).MarshalBinary()
	_, err = p.SignEVM(ctx, connect.NewRequest(&signerv1.SignEVMRequest{
		Ctx: &signerv1.SignContext{KeyId: k.Msg.KeyId, RequestId: "transfer-7", Purpose: signerv1.SignPurpose_SIGN_PURPOSE_WITHDRAWAL}, ChainId: 1, Sequence: 3, UnsignedTx: raw,
	}))
	wantCode(t, err, connect.CodePermissionDenied)

	// Migration from dv-processing: one refused, one imported.
	migReq := func() *signerv1.ImportOwnerRequest {
		return &signerv1.ImportOwnerRequest{
			OwnerRef: "owner-9", Mnemonic: []byte(migratedMnemonic), Passphrase: []byte("migrated passphrase"), TotpSecret: []byte("migratedtotp"),
		}
	}
	bad := migReq()
	bad.Wallets = []*signerv1.MigratedWallet{{Chain: signerv1.Chain_CHAIN_EVM, EvmChainId: 1, Address: "0x1111111111111111111111111111111111111111"}}
	_, err = f.admin().ImportOwner(ctx, connect.NewRequest(bad))
	wantCode(t, err, connect.CodeInvalidArgument)
	mig, err := f.admin().ImportOwner(ctx, connect.NewRequest(migReq()))
	if err != nil {
		t.Fatal(err)
	}
	overTCP := signerv1connect.NewAdminServiceClient(f.tcpClient(&f.processing, nil), "https://"+f.addr)
	_, err = overTCP.ImportOwner(ctx, connect.NewRequest(migReq()))
	wantCode(t, err, connect.CodeUnimplemented) // not routed on TCP

	// Mnemonic export: wrong password, TCP (never), success, rate limit.
	_, err = f.admin().ExportMnemonic(ctx, connect.NewRequest(&signerv1.ExportMnemonicRequest{KeyId: mig.Msg.KeyId, MasterPassword: []byte("wrong export password")}))
	wantCode(t, err, connect.CodePermissionDenied)
	_, err = overTCP.ExportMnemonic(ctx, connect.NewRequest(&signerv1.ExportMnemonicRequest{KeyId: mig.Msg.KeyId, MasterPassword: bytes.Clone(masterPassword)}))
	wantCode(t, err, connect.CodeUnimplemented) // not routed on TCP
	exp, err := f.admin().ExportMnemonic(ctx, connect.NewRequest(&signerv1.ExportMnemonicRequest{KeyId: mig.Msg.KeyId, MasterPassword: bytes.Clone(masterPassword)}))
	if err != nil || string(exp.Msg.Mnemonic) != migratedMnemonic || string(exp.Msg.Passphrase) != "migrated passphrase" {
		t.Fatalf("export: %v", err)
	}
	_, err = f.admin().ExportMnemonic(ctx, connect.NewRequest(&signerv1.ExportMnemonicRequest{KeyId: k.Msg.KeyId, MasterPassword: bytes.Clone(masterPassword)}))
	wantCode(t, err, connect.CodeFailedPrecondition)
	list, err := f.admin().ListKeys(ctx, connect.NewRequest(&signerv1.ListKeysRequest{}))
	if err != nil || len(list.Msg.Keys) != 2 {
		t.Fatalf("list keys: %v", err)
	}
	_, err = overTCP.ListKeys(ctx, connect.NewRequest(&signerv1.ListKeysRequest{}))
	wantCode(t, err, connect.CodeUnimplemented) // not routed on TCP

	f.admin().Lock(ctx, connect.NewRequest(&signerv1.LockRequest{})) //nolint:errcheck
	if _, err := f.admin().ChangeMasterPassword(ctx, connect.NewRequest(&signerv1.ChangeMasterPasswordRequest{
		OldPassword: bytes.Clone(masterPassword), NewPassword: bytes.Clone(newPw), RotateDek: true,
	})); err != nil {
		t.Fatal(err)
	}

	if _, err := p.Status(ctx, connect.NewRequest(&signerv1.StatusRequest{})); err != nil {
		t.Fatal(err)
	}
	entries, raw := f.auditEntries(t)

	// --- no secrets anywhere ---
	secrets := map[string][]byte{
		"master password":     masterPassword,
		"new master password": newPw,
		"wrong password":      []byte("wrong but long password"),
		"mnemonic word set":   []byte("sausage worth useful"),
		"bip39 passphrase":    []byte("my secret passphrase"),
		"totp secret":         []byte(totpSecret),
		"otpauth uri":         []byte("otpauth://"),
		"sealed blob":         []byte(hex.EncodeToString(blob[:16])),
		"encapsulated key":    []byte(hex.EncodeToString(enc[:16])),
		"totp code":           []byte(`"999999"`),
		"migrated mnemonic":   []byte("letter advice cage"),
		"migrated passphrase": []byte("migrated passphrase"),
		"migrated totp":       []byte("migratedtotp"),
		"export password":     []byte("wrong export password"),
	}
	// The whole log goes to journald, so search all of it, not only audit lines.
	for name, sec := range secrets {
		if i := bytes.Index(raw, sec); i >= 0 {
			start := bytes.LastIndexByte(raw[:i], '\n') + 1
			end := i + bytes.IndexByte(raw[i:], '\n')
			t.Errorf("log contains the %s: %s", name, raw[start:end])
		}
	}

	// --- details are there ---
	if e := find(entries, "Unlock", func(e entryJSON) bool { return e.s("result") == "wrong_password" }); e == nil || e.s("attempts_left") == "" {
		t.Error("wrong-password unlock not recorded with attempts_left")
	}
	if e := find(entries, "CreateKey", nil); e == nil || e.s("created_key_id") != k.Msg.KeyId || e.s("origin") != "KEY_ORIGIN_IMPORTED" || e.s("owner_ref") != "store-1" {
		t.Errorf("CreateKey entry: %+v", e)
	}
	if e := find(entries, "ConfirmTOTP", nil); e == nil || e.s("totp") != "totp.invalid" || e.s("code") != "permission_denied" {
		t.Errorf("ConfirmTOTP entry: %+v", e)
	}
	if e := find(entries, "SignEVM", nil); e == nil || e.s("rule") != "withdrawal.not_approved" || e.s("to") != strings.ToLower(to.Hex()) ||
		e.s("amount") != "77" || e.s("request_id") != "transfer-7" || e.s("key_id") != k.Msg.KeyId || e.s("purpose") != "SIGN_PURPOSE_WITHDRAWAL" {
		t.Errorf("SignEVM entry: %+v", e)
	}
	if e := find(entries, "ChangeMasterPassword", nil); e == nil || e.s("rotate_dek") != "true" || e.s("records_reencrypted") == "" {
		t.Errorf("ChangeMasterPassword entry: %+v", e)
	}
	if e := find(entries, "ImportOwner", func(e entryJSON) bool { return e.s("code") == "ok" }); e == nil || e.s("owner_ref") != "owner-9" ||
		e.s("created_key_id") != mig.Msg.KeyId || e.s("origin") != "KEY_ORIGIN_MIGRATED" || e.s("totp_migrated") != "true" {
		t.Errorf("ImportOwner entry: %+v", e)
	}
	if e := find(entries, "ExportMnemonic", func(e entryJSON) bool { return e.s("code") == "ok" }); e == nil || e.s("key_id") != mig.Msg.KeyId ||
		e.s("result") != "exported" || e.s("owner_ref") != "owner-9" || e.s("transport") == "tcp" {
		t.Errorf("ExportMnemonic entry: %+v", e)
	}
	if e := find(entries, "ExportMnemonic", func(e entryJSON) bool { return e.s("result") == "password_rejected" }); e == nil || e.s("code") != "permission_denied" {
		t.Errorf("rejected export entry: %+v", e)
	}
	if find(entries, "Status", nil) != nil {
		t.Error("Status must not be audited")
	}
}

func TestAuditRecordsDeniedRole(t *testing.T) {
	f := start(t, nil)
	adminOverTCP := signerv1connect.NewAdminServiceClient(f.tcpClient(&f.processing, nil), "https://"+f.addr)
	_, err := adminOverTCP.Lock(context.Background(), connect.NewRequest(&signerv1.LockRequest{}))
	wantCode(t, err, connect.CodeUnimplemented) // not routed on TCP
	entries, _ := f.auditEntries(t)
	if e := find(entries, "Lock", func(e entryJSON) bool { return e.s("client") == "processing" }); e == nil || e.s("code") != "not_found" {
		t.Fatalf("denied call not audited: %+v", entries)
	}
}

type brokenAuditor struct{}

func (brokenAuditor) Append(audit.Entry) (audit.Entry, error) {
	return audit.Entry{}, errors.New("disk full")
}

// Without an audit record a state change is not returned (fail closed);
// read-only calls still work.
func TestAuditFailClosed(t *testing.T) {
	f := startWithAuditor(t, brokenAuditor{})
	ctx := context.Background()
	_, err := f.admin().Init(ctx, connect.NewRequest(&signerv1.InitRequest{MasterPassword: bytes.Clone(masterPassword)}))
	wantCode(t, err, connect.CodeInternal)
	if _, err := f.signer(&f.processing).GetAccountPublicKeys(ctx, connect.NewRequest(&signerv1.GetAccountPublicKeysRequest{KeyId: "nope"})); connect.CodeOf(err) != connect.CodeNotFound {
		t.Fatalf("read-only call with a broken audit log: %v", err)
	}
}
