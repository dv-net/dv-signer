package sign

import (
	"context"
	"crypto/ecdh"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/sha1" //nolint:gosec // RFC 6238
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"path/filepath"
	"testing"
	"time"

	"github.com/dv-net/mx/logger"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"google.golang.org/protobuf/proto"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/derive"
	"github.com/dv-net/dv-signer/internal/keys"
	"github.com/dv-net/dv-signer/internal/policy"
	"github.com/dv-net/dv-signer/internal/sign/evm"
	"github.com/dv-net/dv-signer/internal/storage"
	"github.com/dv-net/dv-signer/internal/vault"
)

const abandon = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

type env struct {
	t      *testing.T
	vault  *vault.Vault
	keys   *keys.Service
	policy *policy.Service
	sign   *Service
	keyID  string
	seed   []byte
	now    time.Time
	secret []byte
}

func (e *env) clock() time.Time { return e.now }

// code returns a TOTP code of the next time step (RFC 6238, SHA1, 6 digits).
func (e *env) code() []byte {
	e.now = e.now.Add(30 * time.Second)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], uint64(e.now.Unix()/30)) //nolint:gosec
	m := hmac.New(sha1.New, e.secret)
	m.Write(msg[:])
	sum := m.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	return []byte(fmt.Sprintf("%06d", (binary.BigEndian.Uint32(sum[off:off+4])&0x7fffffff)%1_000_000))
}

func (e *env) enrollTOTP() {
	e.t.Helper()
	uri, err := e.policy.EnrollTOTP(context.Background(), e.keyID, "store")
	if err != nil {
		e.t.Fatal(err)
	}
	u, _ := url.Parse(string(uri))
	e.secret, err = base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(u.Query().Get("secret"))
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.policy.ConfirmTOTP(context.Background(), e.keyID, e.code()); err != nil {
		e.t.Fatal(err)
	}
}

// newEnv imports "abandon ... about" with the Ethereum processing wallet at
// sequence 0 (no binding for BSC).
func newEnv(t *testing.T) *env {
	t.Helper()
	return newEnvWith(t, []string{"evm", "tron", "btc"})
}

func newEnvWith(t *testing.T, networks []string, bindings ...*signerv1.ProcessingWalletBinding) *env {
	t.Helper()
	db, err := storage.Open(filepath.Join(t.TempDir(), "db"), 8, logger.ForTests(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	v, err := vault.New(db, vault.Options{
		InitParams:        vault.Params{MemoryKiB: 8 * 1024, Time: 1, Threads: 1},
		MaxUnlockAttempts: 3, UnlockCooldown: time.Minute,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Init([]byte("correct horse battery staple")); err != nil {
		t.Fatal(err)
	}
	ks := keys.New(db, v, logger.ForTests(t), keys.Options{Networks: keys.Networks{Enabled: networks, EVMChainIDs: []uint64{1, 56}}})

	ik, err := ks.GetImportKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := ecdh.X25519().NewPublicKey(ik.PublicKey)
	hpub, _ := hpke.NewDHKEMPublicKey(pub)
	enc, sender, _ := hpke.NewSender(hpub, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte("dv-signer/import/v1"))
	pt, _ := proto.Marshal(&signerv1.ImportPayload{Mnemonic: []byte(abandon)})
	ct, _ := sender.Seal(keys.ImportAAD(ik.ImportKeyId, "store"), pt)

	resp, err := ks.CreateKey(context.Background(), &signerv1.CreateKeyRequest{
		IdempotencyKey: "i", OwnerRef: "store",
		Source: &signerv1.CreateKeyRequest_ImportKey{ImportKey: &signerv1.ImportKey{ImportKeyId: ik.ImportKeyId, EncapsulatedKey: enc, SealedBlob: ct}},
		ProcessingWallets: append([]*signerv1.ProcessingWalletBinding{
			{Chain: signerv1.Chain_CHAIN_EVM, EvmChainId: 1, Sequence: 0},
			{Chain: signerv1.Chain_CHAIN_TRON, Sequence: 0},
			{Chain: signerv1.Chain_CHAIN_BITCOIN, Sequence: 0},
		}, bindings...),
	})
	if err != nil {
		t.Fatal(err)
	}
	seed, _ := derive.Seed([]byte(abandon), nil)
	e := &env{t: t, vault: v, keys: ks, keyID: resp.KeyId, seed: seed, now: time.Unix(1_800_000_000, 0)}
	e.policy = policy.New(db, v, ks, logger.ForTests(t), policy.Options{
		Issuer: "DVMerchant", MaxFailures: 5, Lockout: time.Minute, ApprovalTTL: time.Hour, RefundInterval: time.Hour, Now: e.clock,
	})
	e.sign = New(ks, e.policy, logger.ForTests(t), Options{
		EVMChainIDs: []uint64{1, 56}, EVMMaxFee: map[uint64]*big.Int{1: big.NewInt(1e16)},
		TronMaxFeeLimit: 100_000_000, TronActivator: tronActivator, ProcessingPayout: true, RefundWithoutTOTP: true, Now: e.clock,
		TONMaxAttached: big.NewInt(100_000_000),
		BTCLikeMaxFee:  map[signerv1.Chain]uint64{signerv1.Chain_CHAIN_BITCOIN: 50_000},
	})
	return e
}

func (e *env) addr(seq uint32) common.Address {
	k, err := derive.DeriveKey(e.seed, derive.Path{Chain: derive.ChainEVM}, seq)
	if err != nil {
		e.t.Fatal(err)
	}
	return common.HexToAddress(k.Address)
}

func native(chainID int64, to common.Address, gas uint64, feeCap int64) []byte {
	b, _ := types.NewTx(&types.DynamicFeeTx{
		ChainID: big.NewInt(chainID), Nonce: 1, GasTipCap: big.NewInt(1), GasFeeCap: big.NewInt(feeCap),
		Gas: gas, To: &to, Value: big.NewInt(12345),
	}).MarshalBinary()
	return b
}

func erc20(chainID int64, token, to common.Address) []byte {
	data := append([]byte{}, evm.SelectorTransfer[:]...)
	data = append(data, common.LeftPadBytes(to.Bytes(), 32)...)
	data = append(data, common.LeftPadBytes(big.NewInt(500).Bytes(), 32)...)
	b, _ := types.NewTx(&types.DynamicFeeTx{
		ChainID: big.NewInt(chainID), Nonce: 2, GasTipCap: big.NewInt(1), GasFeeCap: big.NewInt(1e9),
		Gas: 65000, To: &token, Value: big.NewInt(0), Data: data,
	}).MarshalBinary()
	return b
}

func owned(seq uint32) *signerv1.OwnedDestination {
	return &signerv1.OwnedDestination{Derivation: &signerv1.Derivation{Chain: signerv1.Chain_CHAIN_EVM, Sequence: seq}}
}

func (e *env) req(chainID uint64, seq uint32, tx []byte, own *signerv1.OwnedDestination) *signerv1.SignEVMRequest {
	return &signerv1.SignEVMRequest{
		Ctx:     &signerv1.SignContext{KeyId: e.keyID, RequestId: "r", Purpose: signerv1.SignPurpose_SIGN_PURPOSE_SWEEP},
		ChainId: chainID, Sequence: seq, UnsignedTx: tx, OwnedDestination: own,
	}
}

func rule(err error) string {
	var pe *PolicyError
	if errors.As(err, &pe) {
		return pe.Rule
	}
	return ""
}

func (e *env) mustSign(r *signerv1.SignEVMRequest) *signerv1.SignEVMResponse {
	e.t.Helper()
	resp, err := e.sign.SignEVM(context.Background(), r)
	if err != nil {
		e.t.Fatalf("sign: %v", err)
	}
	var stx types.Transaction
	if err := stx.UnmarshalBinary(resp.SignedTx); err != nil {
		e.t.Fatal(err)
	}
	from, err := types.Sender(types.LatestSignerForChainID(new(big.Int).SetUint64(r.ChainId)), &stx)
	if err != nil || from != e.addr(r.Sequence) || resp.From != evm.Address(from) || stx.Hash().Hex() != resp.TxHash {
		e.t.Fatalf("signed by %s, want %s (%v)", from.Hex(), e.addr(r.Sequence).Hex(), err)
	}
	return resp
}

func TestAllowed(t *testing.T) {
	e := newEnv(t)
	external := common.HexToAddress("0x9999999999999999999999999999999999999999")
	token := common.HexToAddress("0xdAC17F958D2ee523a2206206994597C13D831ec7")

	// gas top-up from the processing wallet -> our seq 3
	e.mustSign(e.req(1, 0, native(1, e.addr(3), 21000, 1e9), owned(3)))
	// payout from the processing wallet (ethereum) to any address: insecure flow, allowed
	e.mustSign(e.req(1, 0, native(1, external, 21000, 1e9), nil))
	e.mustSign(e.req(1, 0, erc20(1, token, external), nil))
	// no fee cap configured for BSC
	if err := e.keys.RegisterProcessingWallet(context.Background(), e.keyID, &signerv1.ProcessingWalletBinding{Chain: signerv1.Chain_CHAIN_EVM, EvmChainId: 56}); err != nil {
		t.Fatal(err)
	}
	e.mustSign(e.req(56, 0, native(56, e.addr(5), 21000, 1e15), owned(5)))
}

// Value moved between hot addresses arrives as a new deposit: never an owned transfer.
func TestHotToHotRefused(t *testing.T) {
	e := newEnv(t)
	token := common.HexToAddress("0xdAC17F958D2ee523a2206206994597C13D831ec7")
	cases := map[string]struct {
		r    *signerv1.SignEVMRequest
		rule string
	}{
		"hot -> hot native":                     {e.req(1, 3, native(1, e.addr(5), 21000, 1e9), owned(5)), "owned_destination.hot_to_hot"},
		"hot -> hot erc20":                      {e.req(1, 3, erc20(1, token, e.addr(5)), owned(5)), "owned_destination.hot_to_hot"},
		"hot -> itself":                         {e.req(1, 3, native(1, e.addr(3), 21000, 1e9), owned(3)), "owned_destination.hot_to_hot"},
		"processing -> hot erc20":               {e.req(1, 0, erc20(1, token, e.addr(3)), owned(3)), "owned_destination.token_to_hot"},
		"unbound network (no processing known)": {e.req(56, 0, native(56, e.addr(3), 21000, 1e9), owned(3)), "owned_destination.hot_to_hot"},
		// not claimed as owned: an external transfer, which needs an approval
		"hot -> hot unclaimed": {e.req(1, 3, native(1, e.addr(5), 21000, 1e9), nil), "withdrawal.not_approved"},
	}
	for name, c := range cases {
		if _, err := e.sign.SignEVM(context.Background(), c.r); rule(err) != c.rule {
			t.Errorf("%s: got %v, want %s", name, err, c.rule)
		}
	}
}

func TestRefused(t *testing.T) {
	e := newEnv(t)
	external := common.HexToAddress("0x9999999999999999999999999999999999999999")
	token := common.HexToAddress("0xdAC17F958D2ee523a2206206994597C13D831ec7")

	cases := map[string]struct {
		r    *signerv1.SignEVMRequest
		rule string
	}{
		"hot to external":                     {e.req(1, 3, native(1, external, 21000, 1e9), nil), "withdrawal.not_approved"},
		"hot erc20 to external":               {e.req(1, 3, erc20(1, token, external), nil), "withdrawal.not_approved"},
		"claimed ours, is not":                {e.req(1, 3, native(1, e.addr(6), 21000, 1e9), owned(5)), "owned_destination.mismatch"},
		"erc20 claimed ours, recipient isn't": {e.req(1, 3, erc20(1, e.addr(5), external), owned(5)), "owned_destination.mismatch"},
		"processing seq on unbound chain":     {e.req(56, 0, native(56, external, 21000, 1e9), nil), "withdrawal.not_approved"},
		"fee above the cap":                   {e.req(1, 3, native(1, e.addr(5), 21000, 1e12), owned(5)), "fee.cap_exceeded"},
		"chain not enabled":                   {e.req(137, 3, native(137, e.addr(5), 21000, 1e9), owned(5)), "evm.chain_not_allowed"},
		"tx chain id differs":                 {e.req(1, 3, native(56, e.addr(5), 21000, 1e9), owned(5)), "evm.chain_id"},
		"foreign cold list": {func() *signerv1.SignEVMRequest {
			r := e.req(1, 3, native(1, external, 21000, 1e9), nil)
			r.Ctx.ColdList = &signerv1.ColdWalletList{}
			return r
		}(), "cold_list.wrong_key"},
		"rescue not implemented": {func() *signerv1.SignEVMRequest {
			r := e.req(1, 3, erc20(1, token, external), nil)
			r.Ctx.Purpose = signerv1.SignPurpose_SIGN_PURPOSE_RESCUE
			return r
		}(), "rescue.not_supported_yet"},
	}
	for name, c := range cases {
		_, err := e.sign.SignEVM(context.Background(), c.r)
		if rule(err) != c.rule {
			t.Errorf("%s: got %v, want rule %s", name, err, c.rule)
		}
	}

	// The purpose is not trusted: claiming PAYOUT from a hot wallet does not help.
	r := e.req(1, 3, native(1, external, 21000, 1e9), nil)
	r.Ctx.Purpose = signerv1.SignPurpose_SIGN_PURPOSE_PAYOUT
	if _, err := e.sign.SignEVM(context.Background(), r); rule(err) != "withdrawal.not_approved" {
		t.Errorf("purpose payout from hot: %v", err)
	}
}

func TestInvalidAndLocked(t *testing.T) {
	e := newEnv(t)
	for name, r := range map[string]*signerv1.SignEVMRequest{
		"no key id":           {Ctx: &signerv1.SignContext{}, ChainId: 1, UnsignedTx: native(1, e.addr(1), 21000, 1)},
		"garbage tx":          e.req(1, 3, []byte{1, 2, 3}, nil),
		"owned not evm":       e.req(1, 3, native(1, e.addr(5), 21000, 1e9), &signerv1.OwnedDestination{Derivation: &signerv1.Derivation{Chain: signerv1.Chain_CHAIN_TRON}}),
		"owned no derivation": e.req(1, 3, native(1, e.addr(5), 21000, 1e9), &signerv1.OwnedDestination{}),
		"hardened sequence":   e.req(1, 1<<31, native(1, e.addr(5), 21000, 1e9), owned(5)),
	} {
		if _, err := e.sign.SignEVM(context.Background(), r); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s: got %v, want ErrInvalidArgument", name, err)
		}
	}

	r := e.req(1, 3, native(1, e.addr(5), 21000, 1e9), owned(5))
	r.Ctx.KeyId = "nope"
	if _, err := e.sign.SignEVM(context.Background(), r); !errors.Is(err, keys.ErrNotFound) {
		t.Errorf("unknown key: %v", err)
	}

	e.vault.Lock()
	if _, err := e.sign.SignEVM(context.Background(), e.req(1, 3, native(1, e.addr(5), 21000, 1e9), owned(5))); !errors.Is(err, vault.ErrLocked) {
		t.Errorf("locked: %v", err)
	}
}

func TestColdListTransfer(t *testing.T) {
	e := newEnv(t)
	e.enrollTOTP()
	cold := common.HexToAddress("0x7777777777777777777777777777777777777777")
	other := common.HexToAddress("0x8888888888888888888888888888888888888888")

	list, err := e.policy.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, []string{cold.Hex()}, e.code())
	if err != nil {
		t.Fatal(err)
	}
	withList := func(r *signerv1.SignEVMRequest) *signerv1.SignEVMRequest {
		r.Ctx.ColdList = list
		r.Ctx.Purpose = signerv1.SignPurpose_SIGN_PURPOSE_COLD_TRANSFER
		return r
	}

	// hot -> cold, native and ERC-20, without any code
	e.mustSign(withList(e.req(1, 3, native(1, cold, 21000, 1e9), nil)))
	e.mustSign(withList(e.req(56, 3, erc20(56, common.HexToAddress("0xdAC17F958D2ee523a2206206994597C13D831ec7"), cold), nil)))

	if _, err := e.sign.SignEVM(context.Background(), withList(e.req(1, 3, native(1, other, 21000, 1e9), nil))); rule(err) != "cold_list.destination_not_listed" {
		t.Fatalf("not on the list: %v", err)
	}

	// After the list is replaced, the old one no longer authorizes anything.
	if _, err := e.policy.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, []string{other.Hex()}, e.code()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.sign.SignEVM(context.Background(), withList(e.req(1, 3, native(1, cold, 21000, 1e9), nil))); rule(err) != "cold_list.stale_version" {
		t.Fatalf("old list: %v", err)
	}
}

func TestApprovedWithdrawal(t *testing.T) {
	e := newEnv(t)
	e.enrollTOTP()
	external := common.HexToAddress("0x9999999999999999999999999999999999999999")

	approve := &signerv1.ApproveWithdrawalRequest{
		KeyId: e.keyID, RequestId: "transfer-42", Chain: signerv1.Chain_CHAIN_EVM, EvmChainId: 1,
		From:        &signerv1.Derivation{Chain: signerv1.Chain_CHAIN_EVM, Sequence: 3},
		Destination: external.Hex(), Amount: big.NewInt(12345).Bytes(), TotpCode: e.code(),
	}
	if _, err := e.policy.ApproveWithdrawal(context.Background(), approve); err != nil {
		t.Fatal(err)
	}

	r := e.req(1, 3, native(1, external, 21000, 1e9), nil)
	r.Ctx.RequestId = "transfer-42"
	r.Ctx.Purpose = signerv1.SignPurpose_SIGN_PURPOSE_WITHDRAWAL
	e.mustSign(r)
	e.mustSign(r) // fee bump / retry with the same nonce

	// The same approval can not pay twice: another nonce is refused.
	b, _ := types.NewTx(&types.DynamicFeeTx{ChainID: big.NewInt(1), Nonce: 99, GasTipCap: big.NewInt(1), GasFeeCap: big.NewInt(1e9), Gas: 21000, To: &external, Value: big.NewInt(12345)}).MarshalBinary()
	r2 := e.req(1, 3, b, nil)
	r2.Ctx.RequestId = "transfer-42"
	if _, err := e.sign.SignEVM(context.Background(), r2); rule(err) != "withdrawal.already_used" {
		t.Fatalf("second nonce: %v", err)
	}

	// Another amount or sender than approved.
	r3 := e.req(1, 4, native(1, external, 21000, 1e9), nil)
	r3.Ctx.RequestId = "transfer-42"
	if _, err := e.sign.SignEVM(context.Background(), r3); rule(err) != "withdrawal.mismatch" {
		t.Fatalf("other sender: %v", err)
	}
	r4 := e.req(1, 3, native(1, external, 21000, 1e9), nil)
	r4.Ctx.RequestId = "unknown"
	if _, err := e.sign.SignEVM(context.Background(), r4); rule(err) != "withdrawal.not_approved" {
		t.Fatalf("unknown request: %v", err)
	}
}
