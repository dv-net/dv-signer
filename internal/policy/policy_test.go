package policy

import (
	"context"
	"encoding/base32"
	"errors"
	"math/big"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dv-net/mx/logger"
	"google.golang.org/protobuf/proto"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/derive"
	"github.com/dv-net/dv-signer/internal/keys"
	"github.com/dv-net/dv-signer/internal/storage"
	"github.com/dv-net/dv-signer/internal/vault"
	"github.com/dv-net/dv-signer/pkg/attest"
)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time      { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) add(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.t = c.t.Add(d) }

type env struct {
	t      *testing.T
	db     *storage.DB
	vault  *vault.Vault
	keys   *keys.Service
	svc    *Service
	clock  *clock
	keyID  string
	secret []byte
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db, err := storage.Open(filepath.Join(t.TempDir(), "db"), 8, logger.ForTests(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	v, err := vault.New(db, vault.Options{InitParams: vault.Params{MemoryKiB: 8 * 1024, Time: 1, Threads: 1}, MaxUnlockAttempts: 3, UnlockCooldown: time.Minute, Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Init([]byte("correct horse battery staple")); err != nil {
		t.Fatal(err)
	}
	ks := keys.New(db, v, logger.ForTests(t), keys.Options{Networks: keys.Networks{Enabled: []string{"evm", "tron"}, EVMChainIDs: []uint64{1}}, Now: c.now})
	k, err := ks.CreateKey(context.Background(), &signerv1.CreateKeyRequest{IdempotencyKey: "i", OwnerRef: "s", Source: &signerv1.CreateKeyRequest_Generate{Generate: &signerv1.GenerateKey{}}})
	if err != nil {
		t.Fatal(err)
	}
	svc := New(db, v, ks, logger.ForTests(t), Options{
		Issuer: "DVMerchant", MaxFailures: 3, Lockout: 15 * time.Minute,
		ColdListDelay: 0, ApprovalTTL: 24 * time.Hour, Now: c.now,
	})
	return &env{t: t, db: db, vault: v, keys: ks, svc: svc, clock: c, keyID: k.KeyId}
}

// enroll enrolls and confirms TOTP, keeping the secret to generate codes.
func (e *env) enroll() {
	e.t.Helper()
	uri, err := e.svc.EnrollTOTP(context.Background(), e.keyID, "my store")
	if err != nil {
		e.t.Fatal(err)
	}
	u, err := url.Parse(string(uri))
	if err != nil {
		e.t.Fatal(err)
	}
	e.secret, err = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(u.Query().Get("secret"))
	if err != nil || len(e.secret) != secretSize {
		e.t.Fatalf("secret: %v", err)
	}
	if err := e.svc.ConfirmTOTP(context.Background(), e.keyID, e.code()); err != nil {
		e.t.Fatal(err)
	}
}

// code returns the code of the next time step (each use moves the clock).
func (e *env) code() []byte {
	e.clock.add(30 * time.Second)
	c := totpCode(e.secret, totpStep(e.clock.now()))
	return c[:]
}

// wrongCode returns a code that matches none of the steps in the window.
func (e *env) wrongCode() []byte {
	for v := 0; ; v++ {
		c := []byte{byte('0' + v/100000%10), byte('0' + v/10000%10), byte('0' + v/1000%10), byte('0' + v/100%10), byte('0' + v/10%10), byte('0' + v%10)}
		if _, ok := matchTOTP(e.secret, c, e.clock.now()); !ok {
			return c
		}
	}
}

func rule(err error) string {
	var v *Violation
	if errors.As(err, &v) {
		return v.Rule
	}
	return ""
}

func TestEnrollConfirmReset(t *testing.T) {
	e := newEnv(t)
	if _, err := e.svc.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, nil, []byte("123456")); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("before enroll: %v", err)
	}
	if st, _, err := e.svc.TOTPStatus(e.keyID); err != nil || st != signerv1.TOTPState_TOTP_STATE_NONE {
		t.Fatalf("status before enroll: %v %v", st, err)
	}
	uri, err := e.svc.EnrollTOTP(context.Background(), e.keyID, "my store")
	if err != nil || !strings.HasPrefix(string(uri), "otpauth://totp/DVMerchant:my%20store?secret=") {
		t.Fatalf("uri %s, %v", uri, err)
	}
	if st, _, _ := e.svc.TOTPStatus(e.keyID); st != signerv1.TOTPState_TOTP_STATE_PENDING {
		t.Fatalf("status after enroll: %v", st)
	}
	// unconfirmed: enroll again returns the same pending secret (a reloaded page keeps its QR)
	again, err := e.svc.EnrollTOTP(context.Background(), e.keyID, "my store")
	if err != nil || string(again) != string(uri) {
		t.Fatalf("re-enroll while pending: %s, %v", again, err)
	}
	if err := e.svc.VerifyTOTP(context.Background(), e.keyID, []byte("123456")); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("verify while pending: %v", err)
	}
	e.enroll()
	if st, _, _ := e.svc.TOTPStatus(e.keyID); st != signerv1.TOTPState_TOTP_STATE_CONFIRMED {
		t.Fatalf("status after confirm: %v", st)
	}
	if _, err := e.svc.EnrollTOTP(context.Background(), e.keyID, "x"); !errors.Is(err, ErrAlreadyEnrolled) {
		t.Fatalf("re-enroll after confirm: %v", err)
	}
	if err := e.svc.ResetTOTP(context.Background(), e.keyID); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.EnrollTOTP(context.Background(), e.keyID, "x"); err != nil {
		t.Fatalf("enroll after reset: %v", err)
	}
	if _, err := e.svc.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, nil, []byte("123456")); !errors.Is(err, ErrNotConfirmed) {
		t.Fatalf("unconfirmed: %v", err)
	}
}

func TestVerifyTOTP(t *testing.T) {
	e := newEnv(t)
	e.enroll()
	addr := []string{"0x1111111111111111111111111111111111111111"}

	// a verified code is not consumed: the merchant checks it and passes it on
	c := e.code()
	for range 2 {
		if err := e.svc.VerifyTOTP(context.Background(), e.keyID, c); err != nil {
			t.Fatalf("verify: %v", err)
		}
	}
	if _, err := e.svc.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, addr, c); err != nil {
		t.Fatalf("the verified code is still usable once: %v", err)
	}
	// still valid for verification after it was consumed by an action
	if err := e.svc.VerifyTOTP(context.Background(), e.keyID, c); err != nil {
		t.Fatalf("verify a consumed code: %v", err)
	}

	// wrong codes count towards the same lockout
	for i := range 3 {
		if err := e.svc.VerifyTOTP(context.Background(), e.keyID, e.wrongCode()); rule(err) != "totp.invalid" {
			t.Fatalf("wrong code %d: %v", i, err)
		}
	}
	if st, until, _ := e.svc.TOTPStatus(e.keyID); st != signerv1.TOTPState_TOTP_STATE_CONFIRMED || until.IsZero() {
		t.Fatalf("status while locked: %v %v", st, until)
	}
	if _, err := e.svc.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, addr, e.code()); rule(err) != "totp.locked" {
		t.Fatalf("locked by verify failures: %v", err)
	}
	if err := e.svc.VerifyTOTP(context.Background(), e.keyID, e.code()); rule(err) != "totp.locked" {
		t.Fatalf("verify while locked: %v", err)
	}
}

func TestReplayAndLockout(t *testing.T) {
	e := newEnv(t)
	e.enroll()
	addr := []string{"0x1111111111111111111111111111111111111111"}

	c := e.code()
	if _, err := e.svc.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, addr, c); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, addr, c); rule(err) != "totp.replayed" {
		t.Fatalf("same code twice: %v", err)
	}
	if _, err := e.svc.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, addr, []byte("12345a")); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("bad format: %v", err)
	}

	for i := range 3 {
		if _, err := e.svc.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, addr, e.wrongCode()); rule(err) != "totp.invalid" {
			t.Fatalf("wrong code %d: %v", i, err)
		}
	}
	// locked: even the right code is refused
	if _, err := e.svc.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, addr, e.code()); rule(err) != "totp.locked" {
		t.Fatalf("after max failures: %v", err)
	}
	e.clock.add(15 * time.Minute)
	if _, err := e.svc.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, addr, e.code()); err != nil {
		t.Fatalf("after lockout: %v", err)
	}
}

func TestColdList(t *testing.T) {
	e := newEnv(t)
	e.enroll()
	a := "0xAAaaAAaaAAaaAAaaAAaaAAaaAAaaAAaaAAaaAAaa"
	b := "0x1111111111111111111111111111111111111111"

	l1, err := e.svc.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, []string{a, b, b}, e.code())
	if err != nil {
		t.Fatal(err)
	}
	if l1.Version != 1 || len(l1.Addresses) != 2 || l1.Addresses[1] != strings.ToLower(a) {
		t.Fatalf("list %+v", l1)
	}
	ident, _ := e.vault.IdentityPublic()
	msg, _ := attest.ColdWalletList{KeyID: l1.KeyId, Chain: uint32(l1.Chain), Version: l1.Version, ActiveFrom: l1.ActiveFrom, Addresses: l1.Addresses}.Message()
	if err := attest.Verify(ident, msg, l1.Signature); err != nil {
		t.Fatal("list signature does not verify")
	}

	if err := e.svc.CheckColdList(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, l1, strings.ToLower(a)); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.CheckColdList(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, l1, "0x2222222222222222222222222222222222222222"); rule(err) != "cold_list.destination_not_listed" {
		t.Fatalf("not listed: %v", err)
	}

	forged := proto.Clone(l1).(*signerv1.ColdWalletList)
	forged.Addresses = append(forged.Addresses[:1:1], "0xffffffffffffffffffffffffffffffffffffffff")
	if err := e.svc.CheckColdList(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, forged, "0xffffffffffffffffffffffffffffffffffffffff"); rule(err) != "cold_list.invalid_signature" {
		t.Fatalf("forged: %v", err)
	}
	if err := e.svc.CheckColdList(context.Background(), "other", signerv1.Chain_CHAIN_EVM, l1, strings.ToLower(a)); rule(err) != "cold_list.wrong_key" {
		t.Fatalf("other key: %v", err)
	}

	// A new list removes a; the old list (still listing a) is now stale.
	if _, err := e.svc.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, []string{b}, e.code()); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.CheckColdList(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, l1, strings.ToLower(a)); rule(err) != "cold_list.stale_version" {
		t.Fatalf("replayed old list: %v", err)
	}

	// Activation delay.
	e.svc.opts.ColdListDelay = time.Hour
	l3, err := e.svc.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, []string{a}, e.code())
	if err != nil {
		t.Fatal(err)
	}
	if err := e.svc.CheckColdList(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, l3, strings.ToLower(a)); rule(err) != "cold_list.not_active" {
		t.Fatalf("before active_from: %v", err)
	}
	e.clock.add(time.Hour)
	if err := e.svc.CheckColdList(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, l3, strings.ToLower(a)); err != nil {
		t.Fatalf("after active_from: %v", err)
	}

	if _, err := e.svc.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, []string{"nope"}, e.code()); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("bad address: %v", err)
	}
}

func approveReq(keyID, reqID string, code []byte) *signerv1.ApproveWithdrawalRequest {
	return &signerv1.ApproveWithdrawalRequest{
		KeyId: keyID, RequestId: reqID, Chain: signerv1.Chain_CHAIN_EVM, EvmChainId: 1,
		From:        &signerv1.Derivation{Chain: signerv1.Chain_CHAIN_EVM, Sequence: 3},
		Destination: "0x9999999999999999999999999999999999999999",
		Amount:      big.NewInt(1000).Bytes(),
		TotpCode:    code,
	}
}

func TestApproval(t *testing.T) {
	e := newEnv(t)
	e.enroll()
	w := Withdrawal{Chain: signerv1.Chain_CHAIN_EVM, EVMChainID: 1, FromSeq: 3, Destination: "0x9999999999999999999999999999999999999999", Amount: big.NewInt(1000), Binding: "7"}

	if err := e.svc.UseApproval(context.Background(), e.keyID, "r1", w); rule(err) != "withdrawal.not_approved" {
		t.Fatalf("before approve: %v", err)
	}
	if _, err := e.svc.ApproveWithdrawal(context.Background(), approveReq(e.keyID, "r1", e.code())); err != nil {
		t.Fatal(err)
	}
	// Idempotent repeat without a fresh code; other parameters are refused.
	if _, err := e.svc.ApproveWithdrawal(context.Background(), approveReq(e.keyID, "r1", e.wrongCode())); err != nil {
		t.Fatalf("repeat: %v", err)
	}
	other := approveReq(e.keyID, "r1", e.code())
	other.Amount = big.NewInt(1001).Bytes()
	if _, err := e.svc.ApproveWithdrawal(context.Background(), other); !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("other params: %v", err)
	}

	wrongAmount := w
	wrongAmount.Amount = big.NewInt(1001)
	if err := e.svc.UseApproval(context.Background(), e.keyID, "r1", wrongAmount); rule(err) != "withdrawal.mismatch" {
		t.Fatalf("amount above the approved: %v", err)
	}
	wrongDest := w
	wrongDest.Destination = "0x8888888888888888888888888888888888888888"
	if err := e.svc.UseApproval(context.Background(), e.keyID, "r1", wrongDest); rule(err) != "withdrawal.mismatch" {
		t.Fatalf("destination mismatch: %v", err)
	}
	// less than approved: a native refund pays the fee from the amount
	w.Amount = big.NewInt(990)
	if err := e.svc.UseApproval(context.Background(), e.keyID, "r1", w); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.UseApproval(context.Background(), e.keyID, "r1", w); err != nil {
		t.Fatalf("re-sign with the same nonce (fee bump): %v", err)
	}
	second := w
	second.Binding = "8"
	if err := e.svc.UseApproval(context.Background(), e.keyID, "r1", second); rule(err) != "withdrawal.already_used" {
		t.Fatalf("second payout with another nonce: %v", err)
	}

	if _, err := e.svc.ApproveWithdrawal(context.Background(), approveReq(e.keyID, "r2", e.code())); err != nil {
		t.Fatal(err)
	}
	e.clock.add(25 * time.Hour)
	if err := e.svc.UseApproval(context.Background(), e.keyID, "r2", w); rule(err) != "withdrawal.expired" {
		t.Fatalf("expired: %v", err)
	}

	bad := approveReq(e.keyID, "r3", e.code())
	bad.EvmChainId = 137
	if _, err := e.svc.ApproveWithdrawal(context.Background(), bad); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("disabled chain: %v", err)
	}
}

func TestReencryptKeepsTOTP(t *testing.T) {
	e := newEnv(t)
	e.enroll()
	e.vault.Lock()
	newPw := []byte("a brand new master password")
	_, n, err := e.vault.RotateDEK([]byte("correct horse battery staple"), newPw, func(tx *storage.Txn, rw vault.Rewrap) (int, error) {
		a, err := keys.Reencrypt(tx, rw)
		if err != nil {
			return 0, err
		}
		b, err := Reencrypt(tx, rw)
		return a + b, err
	})
	if err != nil || n != 2 { // one key record + one TOTP secret
		t.Fatalf("rotate: %d %v", n, err)
	}
	if _, err := e.vault.Unlock(newPw); err != nil {
		t.Fatal(err)
	}
	if _, err := e.svc.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, nil, e.code()); err != nil {
		t.Fatalf("TOTP after DEK rotation: %v", err)
	}
}

func TestNormalizeAddress(t *testing.T) {
	if got, err := NormalizeAddress(signerv1.Chain_CHAIN_EVM, derive.Mainnet, " 0xAbCdEf0000000000000000000000000000000001 "); err != nil || got != "0xabcdef0000000000000000000000000000000001" {
		t.Errorf("evm: %q %v", got, err)
	}
	if got, err := NormalizeAddress(signerv1.Chain_CHAIN_BITCOIN, derive.Mainnet, "BC1QCR8TE4KR609GCAWUTMRZA0J4XV80JY8Z306FYU"); err != nil || got != "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu" {
		t.Errorf("btc: %q %v", got, err)
	}
	if got, err := NormalizeAddress(signerv1.Chain_CHAIN_TRON, derive.Mainnet, "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH"); err != nil || got != "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdH" {
		t.Errorf("tron: %q %v", got, err)
	}
	for _, in := range []string{
		"UQBHyu-oZVDHRYQ1-rKlGqpHy5yAqanPBirEQNMNOmfHLtaT", "EQBHyu-oZVDHRYQ1-rKlGqpHy5yAqanPBirEQNMNOmfHLotW",
		"EQBHyu+oZVDHRYQ1+rKlGqpHy5yAqanPBirEQNMNOmfHLotW", "0:47CAEFA86550c7458435fab2a51aaa47cb9c80a9a9cf062ac440d30d3a67c72e",
	} {
		if got, err := NormalizeAddress(signerv1.Chain_CHAIN_TON, derive.Mainnet, in); err != nil || got != "UQBHyu-oZVDHRYQ1-rKlGqpHy5yAqanPBirEQNMNOmfHLtaT" {
			t.Errorf("ton %q: %q %v", in, got, err)
		}
	}
	for _, c := range []struct {
		chain signerv1.Chain
		in    string
	}{
		{signerv1.Chain_CHAIN_EVM, "abcdef0000000000000000000000000000000001"},
		{signerv1.Chain_CHAIN_EVM, "0x123"},
		{signerv1.Chain_CHAIN_TRON, "TUEZSdKsoDHQMeZwihtdoBiN46zxhGWYdX"},
		{signerv1.Chain_CHAIN_BITCOIN, "ltc1qjmxnz78nmc8nq77wuxh25n2es7rzm5c2rkk4wh"},
		{signerv1.Chain_CHAIN_TON, "UQBHyu-oZVDHRYQ1-rKlGqpHy5yAqanPBirEQNMNOmfHLtaU"},                   // checksum
		{signerv1.Chain_CHAIN_TON, "0:47caefa86550c7458435fab2a51aaa47cb9c80a9a9cf062ac440d30d3a67c7"},   // short
		{signerv1.Chain_CHAIN_TON, "1:47caefa86550c7458435fab2a51aaa47cb9c80a9a9cf062ac440d30d3a67c72e"}, // workchain
		{signerv1.Chain_CHAIN_TON, "0QBHyu-oZVDHRYQ1-rKlGqpHy5yAqanPBirEQNMNOmfHLm0Z"},                   // testnet
	} {
		if _, err := NormalizeAddress(c.chain, derive.Mainnet, c.in); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s %q: %v", c.chain, c.in, err)
		}
	}
}

func TestColdListBatch(t *testing.T) {
	e := newEnv(t)
	e.enroll()
	ctx := context.Background()
	evm := "0x1111111111111111111111111111111111111111"
	evm2 := "0x2222222222222222222222222222222222222222"
	tron := "TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t"
	ident, _ := e.vault.IdentityPublic()
	type cw = signerv1.ColdWallets
	evmC, tronC := signerv1.Chain_CHAIN_EVM, signerv1.Chain_CHAIN_TRON

	// nothing attested yet: a batch may only keep the lists empty
	if _, err := e.svc.AttestColdWalletsBatch(ctx, e.keyID, []*cw{{Chain: evmC, Addresses: []string{evm}}, {Chain: tronC}}, e.code()); rule(err) != "cold_list.batch_adds" {
		t.Fatalf("add to a chain without a list: %v", err)
	}
	if _, err := e.svc.AttestColdWalletsBatch(ctx, e.keyID, []*cw{{Chain: evmC}, {Chain: tronC}}, e.code()); err != nil {
		t.Fatalf("empty lists: %v", err)
	}

	// one list in a batch may add, as AttestColdWallets
	l, err := e.svc.AttestColdWalletsBatch(ctx, e.keyID, []*cw{{Chain: evmC, Addresses: []string{evm, evm2}}}, e.code())
	if err != nil {
		t.Fatal(err)
	}
	evmL := l[0]
	tronL, err := e.svc.AttestColdWallets(ctx, e.keyID, tronC, []string{tron}, e.code())
	if err != nil {
		t.Fatal(err)
	}
	if evmL.Version != 2 || tronL.Version != 2 {
		t.Fatalf("versions %d %d", evmL.Version, tronL.Version)
	}

	// refused before the code: nothing changes, the code stays usable
	c := e.code()
	forged := proto.Clone(evmL).(*signerv1.ColdWalletList)
	forged.Addresses = append(forged.Addresses, "0xffffffffffffffffffffffffffffffffffffffff")
	for name, tc := range map[string]struct {
		items []*cw
		rule  string
	}{
		"adds an address":    {[]*cw{{Chain: evmC, Addresses: []string{evm, "0x3333333333333333333333333333333333333333"}, Current: evmL}, {Chain: tronC, Current: tronL}}, "cold_list.batch_adds"},
		"no current list":    {[]*cw{{Chain: evmC, Addresses: []string{evm}}, {Chain: tronC, Current: tronL}}, "cold_list.batch_current"},
		"forged current":     {[]*cw{{Chain: evmC, Addresses: []string{"0xffffffffffffffffffffffffffffffffffffffff"}, Current: forged}, {Chain: tronC, Current: tronL}}, "cold_list.batch_current"},
		"current of a chain": {[]*cw{{Chain: evmC, Current: tronL}, {Chain: tronC, Current: tronL}}, "cold_list.batch_current"},
	} {
		if _, err := e.svc.AttestColdWalletsBatch(ctx, e.keyID, tc.items, c); rule(err) != tc.rule {
			t.Fatalf("%s: %v", name, err)
		}
	}
	for name, items := range map[string][]*cw{
		"empty":         nil,
		"nil item":      {nil},
		"twice a chain": {{Chain: evmC, Current: evmL}, {Chain: evmC, Current: evmL}},
		"bad address":   {{Chain: evmC, Current: evmL}, {Chain: tronC, Addresses: []string{"nope"}, Current: tronL}},
		"not enabled":   {{Chain: evmC, Current: evmL}, {Chain: signerv1.Chain_CHAIN_BITCOIN}},
	} {
		if _, err := e.svc.AttestColdWalletsBatch(ctx, e.keyID, items, c); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("%s: %v", name, err)
		}
	}
	if err := e.svc.CheckColdList(ctx, e.keyID, tronC, tronL, tron); err != nil {
		t.Fatalf("tron list changed by a refused batch: %v", err)
	}

	// removing from both chains with one code (evm2 is case-insensitive in EVM)
	lists, err := e.svc.AttestColdWalletsBatch(ctx, e.keyID, []*cw{
		{Chain: tronC, Current: tronL},
		{Chain: evmC, Addresses: []string{"0x" + strings.ToUpper(evm2[2:])}, Current: evmL},
	}, c)
	if err != nil {
		t.Fatalf("remove: %v", err)
	}
	if len(lists) != 2 || lists[0].Chain != tronC || lists[0].Version != 3 || len(lists[0].Addresses) != 0 ||
		lists[1].Chain != evmC || lists[1].Version != 3 || len(lists[1].Addresses) != 1 || lists[1].Addresses[0] != evm2 {
		t.Fatalf("lists %+v", lists)
	}
	for _, l := range lists {
		msg, _ := attest.ColdWalletList{KeyID: l.KeyId, Chain: uint32(l.Chain), Version: l.Version, ActiveFrom: l.ActiveFrom, Addresses: l.Addresses}.Message()
		if err := attest.Verify(ident, msg, l.Signature); err != nil {
			t.Fatalf("%s: signature does not verify", l.Chain)
		}
	}
	if err := e.svc.CheckColdList(ctx, e.keyID, tronC, tronL, tron); rule(err) != "cold_list.stale_version" {
		t.Fatalf("old tron list: %v", err)
	}

	// the code was consumed once for the whole batch
	if _, err := e.svc.AttestColdWalletsBatch(ctx, e.keyID, []*cw{{Chain: evmC, Current: lists[1]}, {Chain: tronC, Current: lists[0]}}, c); rule(err) != "totp.replayed" {
		t.Fatalf("same code twice: %v", err)
	}
	// an old current list is refused
	if _, err := e.svc.AttestColdWalletsBatch(ctx, e.keyID, []*cw{{Chain: evmC, Current: evmL}, {Chain: tronC, Current: lists[0]}}, e.code()); rule(err) != "cold_list.stale_version" {
		t.Fatalf("old current list: %v", err)
	}

	// a wrong code changes nothing
	if _, err := e.svc.AttestColdWalletsBatch(ctx, e.keyID, []*cw{{Chain: evmC, Current: lists[1]}, {Chain: tronC, Current: lists[0]}}, e.wrongCode()); rule(err) != "totp.invalid" {
		t.Fatalf("wrong code: %v", err)
	}
	if err := e.svc.CheckColdList(ctx, e.keyID, evmC, lists[1], evm2); err != nil {
		t.Fatalf("evm list after a wrong code: %v", err)
	}
}
