package sign

import (
	"context"
	"math/big"
	"testing"
	"time"

	"github.com/btcsuite/btcd/btcutil/base58"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	tronpb "github.com/dv-net/dv-signer/api/tron"
	"github.com/dv-net/dv-signer/internal/derive"
	"github.com/dv-net/dv-signer/internal/sign/tron"
)

func (e *env) tronAddr(seq uint32) []byte {
	e.t.Helper()
	k, err := derive.DeriveKey(e.seed, derive.Path{Chain: derive.ChainTron}, seq)
	if err != nil {
		e.t.Fatal(err)
	}
	payload, version, err := base58.CheckDecode(k.Address)
	if err != nil {
		e.t.Fatal(err)
	}
	return append([]byte{version}, payload...)
}

var tronExternal = func() []byte {
	payload, version, _ := base58.CheckDecode("TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t")
	return append([]byte{version}, payload...)
}()

func (e *env) tronRaw(typ tronpb.Transaction_Contract_ContractType, m proto.Message, feeLimit int64, expiresIn time.Duration) []byte {
	e.t.Helper()
	a, err := anypb.New(m)
	if err != nil {
		e.t.Fatal(err)
	}
	raw := &tronpb.TransactionRaw{
		RefBlockBytes: []byte{1, 2}, RefBlockHash: []byte{1, 2, 3, 4, 5, 6, 7, 8},
		Expiration: e.now.Add(expiresIn).UnixMilli(), Timestamp: e.now.UnixMilli(), FeeLimit: feeLimit,
		Contract: []*tronpb.Transaction_Contract{{Type: typ, Parameter: a}},
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(raw)
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

func (e *env) trx(from uint32, to []byte, amount int64) []byte {
	return e.tronRaw(tronpb.Transaction_Contract_TransferContract, &tronpb.TransferContract{OwnerAddress: e.tronAddr(from), ToAddress: to, Amount: amount}, 0, time.Minute)
}

func (e *env) trc20(from uint32, to []byte, feeLimit int64) []byte {
	data := append([]byte{0xa9, 0x05, 0x9c, 0xbb}, append(make([]byte, 12), to[1:]...)...)
	data = append(data, make([]byte, 31)...)
	data = append(data, 7)
	return e.tronRaw(tronpb.Transaction_Contract_TriggerSmartContract, &tronpb.TriggerSmartContract{OwnerAddress: e.tronAddr(from), ContractAddress: tronExternal, Data: data}, feeLimit, time.Minute)
}

func (e *env) delegate(from uint32, to []byte) []byte {
	return e.tronRaw(tronpb.Transaction_Contract_DelegateResourceContract, &tronpb.DelegateResourceContract{OwnerAddress: e.tronAddr(from), ReceiverAddress: to, Resource: tronpb.ResourceCode_ENERGY, Balance: 1_000_000}, 0, time.Minute)
}

// tronActivator is the activator contract of the test env (dv-processing default).
var tronActivator = func() []byte {
	payload, version, _ := base58.CheckDecode("TQuCVz7ZXMwcuT2ERcBYCZzLeNAZofcTgY")
	return append([]byte{version}, payload...)
}()

func activateData(target []byte) []byte {
	return append([]byte{0x1c, 0x5a, 0x9d, 0x9c}, append(make([]byte, 12), target[1:]...)...)
}

// activate calls activate(target) on contract from the wallet of sequence from.
func (e *env) activate(from uint32, contract, target []byte) []byte {
	return e.tronRaw(tronpb.Transaction_Contract_TriggerSmartContract, &tronpb.TriggerSmartContract{
		OwnerAddress: e.tronAddr(from), ContractAddress: contract, Data: activateData(target),
	}, 30_000_000, time.Minute)
}

func (e *env) accountCreate(from uint32, to []byte) []byte {
	return e.tronRaw(tronpb.Transaction_Contract_AccountCreateContract, &tronpb.AccountCreateContract{OwnerAddress: e.tronAddr(from), AccountAddress: to}, 0, time.Minute)
}

func tronOwned(seq uint32) *signerv1.OwnedDestination {
	return &signerv1.OwnedDestination{Derivation: &signerv1.Derivation{Chain: signerv1.Chain_CHAIN_TRON, Sequence: seq}}
}

func (e *env) treq(seq uint32, raw []byte, own *signerv1.OwnedDestination) *signerv1.SignTronRequest {
	return &signerv1.SignTronRequest{Ctx: &signerv1.SignContext{KeyId: e.keyID, RequestId: "r"}, Sequence: seq, RawData: raw, OwnedDestination: own}
}

func (e *env) mustSignTron(r *signerv1.SignTronRequest) *signerv1.SignTronResponse {
	e.t.Helper()
	resp, err := e.sign.SignTron(context.Background(), r)
	if err != nil {
		e.t.Fatalf("sign: %v", err)
	}
	var stx tronpb.Transaction
	if err := proto.Unmarshal(resp.SignedTx, &stx); err != nil || len(stx.Signature) != 1 {
		e.t.Fatalf("signed tx: %v", err)
	}
	tx, err := tron.Parse(r.RawData, e.now, e.sign.opts.TronActivator)
	if err != nil {
		e.t.Fatal(err)
	}
	who, err := tron.Signer(tx.TxID, stx.Signature[0])
	if err != nil || tron.Address(who) != tron.Address(e.tronAddr(r.Sequence)) {
		e.t.Fatalf("signed by %s, want %s (%v)", tron.Address(who), tron.Address(e.tronAddr(r.Sequence)), err)
	}
	return resp
}

func TestTronAllowed(t *testing.T) {
	e := newEnv(t)
	e.mustSignTron(e.treq(0, e.trx(0, e.tronAddr(5), 1_000_000), tronOwned(5))) // TRX for fees to a hot address
	e.mustSignTron(e.treq(0, e.delegate(0, e.tronAddr(3)), tronOwned(3)))       // energy to our hot wallet
	e.mustSignTron(e.treq(0, e.trx(0, tronExternal, 2_000_000), nil))           // payout from the processing wallet
	e.mustSignTron(e.treq(0, e.trc20(0, tronExternal, 30_000_000), nil))        // TRC-20 payout
}

func TestTronActivation(t *testing.T) {
	e := newEnv(t)
	// our hot wallet, through the activator contract and the system contract
	e.mustSignTron(e.treq(0, e.activate(0, tronActivator, e.tronAddr(3)), tronOwned(3)))
	e.mustSignTron(e.treq(0, e.accountCreate(0, e.tronAddr(3)), tronOwned(3)))
	// the payout recipient, from the processing wallet only
	e.mustSignTron(e.treq(0, e.activate(0, tronActivator, tronExternal), nil))
	e.mustSignTron(e.treq(0, e.accountCreate(0, tronExternal), nil))

	cases := map[string]struct {
		r    *signerv1.SignTronRequest
		rule string
	}{
		"hot activates external":          {e.treq(3, e.activate(3, tronActivator, tronExternal), nil), "tron.resource_needs_owned_destination"},
		"hot creates external account":    {e.treq(3, e.accountCreate(3, tronExternal), nil), "tron.resource_needs_owned_destination"},
		"claimed ours, is not":            {e.treq(0, e.activate(0, tronActivator, e.tronAddr(6)), tronOwned(5)), "owned_destination.mismatch"},
		"activate on another contract":    {e.treq(0, e.activate(0, tronExternal, e.tronAddr(3)), tronOwned(3)), "tron.call_not_allowed"},
		"processing delegates externally": {e.treq(0, e.delegate(0, tronExternal), nil), "tron.resource_needs_owned_destination"},
	}
	for name, c := range cases {
		if _, err := e.sign.SignTron(context.Background(), c.r); rule(err) != c.rule {
			t.Errorf("%s: got %v, want rule %s", name, err, c.rule)
		}
	}
}

func TestTronRefused(t *testing.T) {
	e := newEnv(t)
	cases := map[string]struct {
		r    *signerv1.SignTronRequest
		rule string
	}{
		"hot to external":           {e.treq(3, e.trx(3, tronExternal, 1), nil), "withdrawal.not_approved"},
		"claimed ours, is not":      {e.treq(3, e.trx(3, e.tronAddr(6), 1), tronOwned(5)), "owned_destination.mismatch"},
		"delegate to external":      {e.treq(0, e.delegate(0, tronExternal), nil), "tron.resource_needs_owned_destination"},
		"owner is another sequence": {e.treq(3, e.trx(4, e.tronAddr(5), 1), tronOwned(5)), "tron.owner_mismatch"},
		"fee_limit above the cap":   {e.treq(3, e.trc20(3, e.tronAddr(0), 200_000_000), tronOwned(0)), "fee.cap_exceeded"},
		"expired":                   {e.treq(3, e.tronRaw(tronpb.Transaction_Contract_TransferContract, &tronpb.TransferContract{OwnerAddress: e.tronAddr(3), ToAddress: e.tronAddr(5), Amount: 1}, 0, -time.Second), tronOwned(5)), "tron.expired"},
	}
	for name, c := range cases {
		if _, err := e.sign.SignTron(context.Background(), c.r); rule(err) != c.rule {
			t.Errorf("%s: got %v, want rule %s", name, err, c.rule)
		}
	}
}

func TestTronColdListAndApproval(t *testing.T) {
	e := newEnv(t)
	e.enrollTOTP()
	cold := e.tronAddr(900)

	list, err := e.policy.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_TRON, []string{tron.Address(cold)}, e.code())
	if err != nil {
		t.Fatal(err)
	}
	r := e.treq(3, e.trx(3, cold, 5_000_000), nil)
	r.Ctx.ColdList = list
	e.mustSignTron(r)

	// TOTP-approved withdrawal, bound to the txid of the first signature.
	if _, err := e.policy.ApproveWithdrawal(context.Background(), &signerv1.ApproveWithdrawalRequest{
		KeyId: e.keyID, RequestId: "w1", Chain: signerv1.Chain_CHAIN_TRON,
		From:        &signerv1.Derivation{Chain: signerv1.Chain_CHAIN_TRON, Sequence: 3},
		Destination: tron.Address(tronExternal), Amount: big.NewInt(1_234_000).Bytes(), TotpCode: e.code(),
	}); err != nil {
		t.Fatal(err)
	}
	first := e.trx(3, tronExternal, 1_234_000)
	w := e.treq(3, first, nil)
	w.Ctx.RequestId = "w1"
	e.mustSignTron(w)
	e.mustSignTron(w) // the same transaction again (retry): allowed

	e.now = e.now.Add(time.Second) // another expiration: another txid = a second payout
	w2 := e.treq(3, e.trx(3, tronExternal, 1_234_000), nil)
	w2.Ctx.RequestId = "w1"
	if _, err := e.sign.SignTron(context.Background(), w2); rule(err) != "withdrawal.already_used" {
		t.Fatalf("second transaction for one approval: %v", err)
	}
}
