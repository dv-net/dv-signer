package migrate

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dv-net/mx/logger"
	"google.golang.org/protobuf/proto"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/derive"
	"github.com/dv-net/dv-signer/internal/keys"
	"github.com/dv-net/dv-signer/internal/policy"
	"github.com/dv-net/dv-signer/internal/storage"
	"github.com/dv-net/dv-signer/internal/vault"
)

const (
	owner    = "3f0c1f5e-7a53-4a3f-9d7e-0d6a2b9f1c11"
	mnemonic = "legal winner thank year wave sausage worth useful legal winner thank yellow"
	btcHot   = "bc1q6awlg7krz9wx8gqaddsgax809nl7859rjtlcu6"       // golden vectors: sequence 3
	tonProc  = "UQBrw0MOZyO5dPbuh-iY3uGvZ63R9xc_0a7ddgwKUByq_UWB" // sequence 0
	tonHot   = "UQAP0W1HZFzt-4z94_kj2DiyiSQcS7Ef7YKmhO586lS63-F2" // sequence 1

	// Made by dv-processing pkg/encryption with the owner id as the password.
	encMnemonic = "ENCv1:34UugiH60RPOmg7U86cuengIDhjos5Gz5FlrU43tO3oxvkzUV5jXONxy0hFjOzQ+9X35oCdTDKpmYckwjqTWm0bsvzpSdC46LLRAjU4RMltd+O7cc8Q76BMbn4tysbrbwHg+JuFaxz+yXh/fR+AKxUTo8rDqm3s="
	encOTP      = "ENCv1:2p6nn9/La/YNMCnUxeLKvRbgLARpxZEkrxjG7ZPceLtNliwIv+tz22DfQTRVK00dMlLVFfJdHF7vWeAvaaAZNl0mUH9Z0Td5znNslAR7d+5HstQV4Qqd7vh4HFaH4401cMk="
)

func line(t *testing.T, fields map[string]any) []byte {
	t.Helper()
	for _, k := range []string{"mnemonic", "passphrase", "otp_data", "otp_secret"} {
		if v, ok := fields[k].(string); ok {
			fields[k] = base64.StdEncoding.EncodeToString([]byte(v))
		}
	}
	b, err := json.Marshal(fields)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseLineEncrypted(t *testing.T) {
	req, skipped, err := ParseLine(line(t, map[string]any{
		"owner_id": owner, "mnemonic": encMnemonic, "passphrase": nil, "otp_data": encOTP,
		"hot": []any{
			map[string]any{"blockchain": "bitcoin", "address": btcHot, "sequence": 3},
			map[string]any{"blockchain": "polygon", "address": "0xAB", "sequence": 7},
		},
		"processing": []any{map[string]any{"blockchain": "bsc", "address": "0xAB", "sequence": 5}, map[string]any{"blockchain": "ton", "address": "UQ", "sequence": 0}},
		"cold": []any{
			map[string]any{"blockchain": "ethereum", "address": "0x1"},
			map[string]any{"blockchain": "bsc", "address": "0x2"},
			map[string]any{"blockchain": "tron", "address": "T"},
			map[string]any{"blockchain": "linea", "address": "0x3"},
		},
	}), []uint64{1, 56})
	if err != nil {
		t.Fatal(err)
	}
	if string(req.Mnemonic) != mnemonic || len(req.Passphrase) != 0 || !bytes.Equal(req.TotpSecret, []byte("Hello!\xde\xad\xbe\xef")) {
		t.Fatal("secrets decoded wrong")
	}
	if len(req.Wallets) != 3 || !req.Wallets[0].Processing || req.Wallets[0].EvmChainId != 56 || req.Wallets[1].Chain != signerv1.Chain_CHAIN_TON ||
		req.Wallets[2].Chain != signerv1.Chain_CHAIN_BITCOIN || req.Wallets[2].Processing {
		t.Fatalf("wallets: %v", req.Wallets)
	}
	if strings.Join(skipped, ",") != "linea,polygon" {
		t.Fatalf("skipped: %v", skipped)
	}
	if len(req.ColdWallets) != 2 || len(req.ColdWallets[0].Addresses) != 2 {
		t.Fatalf("cold wallets: %v", req.ColdWallets)
	}
}

func TestParseLineTOTP(t *testing.T) {
	for name, c := range map[string]struct {
		data, secret any
		confirmed    bool
		want         int // secret length
	}{
		"not confirmed":       {`{"otp_secret":"JBSWY3DPEHPK3PXP","otp_confirmed":false}`, nil, true, 0},
		"plain json, padding": {`{"otp_secret": "jbswy3dpehpk3pxp====", "otp_confirmed": true}`, nil, false, 10},
		"legacy columns":      {nil, "JBSWY3DPEHPK3PXP", true, 10},
		"nothing":             {nil, nil, false, 0},
	} {
		req, _, err := ParseLine(line(t, map[string]any{"owner_id": owner, "mnemonic": mnemonic, "otp_data": c.data, "otp_secret": c.secret, "otp_confirmed": c.confirmed}), []uint64{1, 56})
		if err != nil || len(req.TotpSecret) != c.want {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// Errors must not quote secrets.
func TestParseLineErrors(t *testing.T) {
	for name, l := range map[string][]byte{
		"json":            []byte(`{"owner_id":"` + owner + `","mnemonic": legal winner`),
		"no mnemonic":     line(t, map[string]any{"owner_id": owner}),
		"wrong owner id":  line(t, map[string]any{"owner_id": "other", "mnemonic": encMnemonic}),
		"bad otp":         line(t, map[string]any{"owner_id": owner, "mnemonic": mnemonic, "otp_data": `{"otp_secret":"JBSWY1!","otp_confirmed":true}`}),
		"missing otp":     line(t, map[string]any{"owner_id": owner, "mnemonic": mnemonic, "otp_data": `{"otp_secret":null,"otp_confirmed":true}`}),
		"unknown network": line(t, map[string]any{"owner_id": owner, "mnemonic": mnemonic, "hot": []any{map[string]any{"blockchain": "solana", "address": "x"}}}),
	} {
		_, _, err := ParseLine(l, []uint64{1, 56})
		if err == nil {
			t.Errorf("%s: no error", name)
		} else if strings.Contains(err.Error(), "legal") || strings.Contains(err.Error(), "JBSWY") {
			t.Errorf("%s: secret in the error: %v", name, err)
		}
	}
}

type env struct {
	db    *storage.DB
	vault *vault.Vault
	keys  *keys.Service
	svc   *Service
	pol   *policy.Service
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db, err := storage.Open(filepath.Join(t.TempDir(), "db"), 8, logger.ForTests(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	v, err := vault.New(db, vault.Options{InitParams: vault.Params{MemoryKiB: 8 * 1024, Time: 1, Threads: 1}, MaxUnlockAttempts: 3, UnlockCooldown: time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Init([]byte("correct horse battery staple")); err != nil {
		t.Fatal(err)
	}
	k := keys.New(db, v, logger.ForTests(t), keys.Options{Networks: keys.Networks{Enabled: []string{"btc", "evm", "ton"}, EVMChainIDs: []uint64{1, 56}}})
	p := policy.New(db, v, k, logger.ForTests(t), policy.Options{Issuer: "x", MaxFailures: 3, Lockout: time.Minute, ColdListDelay: time.Hour, ApprovalTTL: time.Hour})
	return &env{db: db, vault: v, keys: k, svc: New(db, k, p), pol: p}
}

const coldAddr = "0x9999999999999999999999999999999999999999"

func evmAddress(t *testing.T, seq uint32) string {
	t.Helper()
	seed, err := derive.Seed([]byte(mnemonic), nil)
	if err != nil {
		t.Fatal(err)
	}
	k, err := derive.DeriveKey(seed, derive.Path{Chain: derive.ChainEVM}, seq)
	if err != nil {
		t.Fatal(err)
	}
	return k.Address
}

func request(t *testing.T) *signerv1.ImportOwnerRequest {
	t.Helper()
	return &signerv1.ImportOwnerRequest{
		OwnerRef: owner, Mnemonic: []byte(mnemonic), TotpSecret: []byte("0123456789"),
		Wallets: []*signerv1.MigratedWallet{
			{Chain: signerv1.Chain_CHAIN_EVM, EvmChainId: 1, Sequence: 0, Address: evmAddress(t, 0), Processing: true},
			{Chain: signerv1.Chain_CHAIN_EVM, EvmChainId: 56, Sequence: 5, Address: "0x" + strings.ToUpper(evmAddress(t, 5)[2:]), Processing: true},
			{Chain: signerv1.Chain_CHAIN_TON, Sequence: 0, Address: tonProc, Processing: true},
			{Chain: signerv1.Chain_CHAIN_BITCOIN, Sequence: 3, Address: btcHot},
			{Chain: signerv1.Chain_CHAIN_TON, Sequence: 1, Address: tonHot},
		},
		ColdWallets: []*signerv1.MigratedColdWallets{{Chain: signerv1.Chain_CHAIN_EVM, Addresses: []string{coldAddr}}},
	}
}

func (e *env) count(t *testing.T) int {
	t.Helper()
	n := 0
	for _, p := range []string{storage.PrefixKeys, storage.PrefixFingerIdx, storage.PrefixTOTP, storage.PrefixProcWal, storage.PrefixPolicy, storage.PrefixMigrated} {
		if err := e.db.Scan(p, func(string, []byte) error { n++; return nil }); err != nil {
			t.Fatal(err)
		}
	}
	return n
}

func TestImportOwner(t *testing.T) {
	e, ctx := newEnv(t), context.Background()

	req := request(t)
	req.VerifyOnly = true
	resp, err := e.svc.ImportOwner(ctx, req)
	if err != nil || resp.KeyId != "" || e.count(t) != 0 {
		t.Fatalf("verify only: %v %v, %d records", resp, err, e.count(t))
	}

	resp, err = e.svc.ImportOwner(ctx, request(t))
	if err != nil || resp.AlreadyImported {
		t.Fatal(resp, err)
	}
	if seq, ok, _ := e.keys.ProcessingSequence(resp.KeyId, signerv1.Chain_CHAIN_EVM, 56); !ok || seq != 5 {
		t.Fatal("processing wallet is not bound")
	}
	if _, ok, _ := e.keys.ProcessingSequence(resp.KeyId, signerv1.Chain_CHAIN_TON, 0); !ok {
		t.Fatal("TON processing wallet is not bound")
	}
	if _, ok, _ := e.keys.ProcessingSequence(resp.KeyId, signerv1.Chain_CHAIN_BITCOIN, 0); ok {
		t.Fatal("a hot wallet was bound as processing")
	}
	// Active immediately, although cold_list_delay is set.
	if err := e.pol.CheckColdList(ctx, resp.KeyId, signerv1.Chain_CHAIN_EVM, resp.ColdLists[0], coldAddr); err != nil {
		t.Fatal(err)
	}
	// TOTP is confirmed: it can not be enrolled again.
	if _, err := e.pol.EnrollTOTP(ctx, resp.KeyId, "a"); !errors.Is(err, policy.ErrAlreadyEnrolled) {
		t.Fatal(err)
	}
	// Seed parity through the stored key.
	if err := e.keys.WithSeed(resp.KeyId, func(seed []byte) error {
		k, err := derive.DeriveKey(seed, derive.Path{Chain: derive.ChainEVM}, 5)
		if err == nil && k.Address != evmAddress(t, 5) {
			t.Error("wrong stored seed")
		}
		return err
	}); err != nil {
		t.Fatal(err)
	}

	// Repeat: the same result, nothing new.
	n := e.count(t)
	again, err := e.svc.ImportOwner(ctx, request(t))
	if err != nil || !again.AlreadyImported || again.KeyId != resp.KeyId || !proto.Equal(again.ColdLists[0], resp.ColdLists[0]) || e.count(t) != n {
		t.Fatal(again, err)
	}
	// Another owner with the same mnemonic.
	dup := request(t)
	dup.OwnerRef = "another"
	if _, err := e.svc.ImportOwner(ctx, dup); !errors.Is(err, keys.ErrAlreadyExists) {
		t.Fatal(err)
	}
	// The same owner with another mnemonic.
	other := request(t)
	other.Passphrase = []byte("x")
	if _, err := e.svc.ImportOwner(ctx, other); !errors.Is(err, keys.ErrAlreadyExists) {
		t.Fatal(err)
	}
}

func TestImportOwnerRefusals(t *testing.T) {
	e, ctx := newEnv(t), context.Background()
	for name, mutate := range map[string]func(*signerv1.ImportOwnerRequest){
		"address mismatch":     func(r *signerv1.ImportOwnerRequest) { r.Wallets[3].Sequence = 4 },
		"ton mismatch":         func(r *signerv1.ImportOwnerRequest) { r.Wallets[4].Sequence = 2 },
		"ton bounceable":       func(r *signerv1.ImportOwnerRequest) { r.Wallets[4].Address = "EQ" + tonHot[2:] },
		"wrong passphrase":     func(r *signerv1.ImportOwnerRequest) { r.Passphrase = []byte("x") },
		"network not enabled":  func(r *signerv1.ImportOwnerRequest) { r.Wallets[3].Chain = signerv1.Chain_CHAIN_TRON },
		"evm chain not listed": func(r *signerv1.ImportOwnerRequest) { r.Wallets[0].EvmChainId = 137 },
		"two processing":       func(r *signerv1.ImportOwnerRequest) { r.Wallets[1].EvmChainId = 1 },
		"bad mnemonic":         func(r *signerv1.ImportOwnerRequest) { r.Mnemonic = []byte("legal winner") },
		"short totp secret":    func(r *signerv1.ImportOwnerRequest) { r.TotpSecret = []byte("123") },
		"bad cold address":     func(r *signerv1.ImportOwnerRequest) { r.ColdWallets[0].Addresses[0] = "0x12" },
		"no owner":             func(r *signerv1.ImportOwnerRequest) { r.OwnerRef = "" },
	} {
		for _, verify := range []bool{true, false} {
			r := request(t)
			mutate(r)
			r.VerifyOnly = verify
			if _, err := e.svc.ImportOwner(ctx, r); !errors.Is(err, keys.ErrInvalidArgument) && !errors.Is(err, policy.ErrInvalidArgument) {
				t.Errorf("%s (verify %v): %v", name, verify, err)
			}
		}
	}
	e.vault.Lock()
	if _, err := e.svc.ImportOwner(ctx, request(t)); !errors.Is(err, vault.ErrLocked) {
		t.Errorf("locked: %v", err)
	}
	if n := e.count(t); n != 0 {
		t.Fatalf("%d records written by refused imports", n)
	}
}

// The mnemonic is not normalized: the seed must stay the same.
func TestImportKeepsMnemonicBytes(t *testing.T) {
	e := newEnv(t)
	raw := strings.Replace(mnemonic, " ", "  ", 1)
	seed, _ := derive.Seed([]byte(raw), nil)
	k, _ := derive.DeriveKey(seed, derive.Path{Chain: derive.ChainEVM}, 1)
	if k.Address == evmAddress(t, 1) {
		t.Fatal("bad test")
	}
	if _, err := e.svc.ImportOwner(context.Background(), &signerv1.ImportOwnerRequest{
		OwnerRef: owner, Mnemonic: []byte(raw),
		Wallets: []*signerv1.MigratedWallet{{Chain: signerv1.Chain_CHAIN_EVM, EvmChainId: 1, Sequence: 1, Address: k.Address}},
	}); err != nil {
		t.Fatal(err)
	}
}
