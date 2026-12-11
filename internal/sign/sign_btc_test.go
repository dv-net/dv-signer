package sign

import (
	"bytes"
	"context"
	"errors"
	"math/big"
	"testing"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/derive"
)

func p2wpkh(seq uint32) *signerv1.Derivation {
	return &signerv1.Derivation{Chain: signerv1.Chain_CHAIN_BITCOIN, AddressType: signerv1.AddressType_ADDRESS_TYPE_P2WPKH, Sequence: seq}
}

func (e *env) btcAddr(seq uint32) string {
	e.t.Helper()
	k, err := derive.DeriveKey(e.seed, derive.Path{Chain: derive.ChainBitcoin, AddressType: derive.AddressTypeP2WPKH}, seq)
	if err != nil {
		e.t.Fatal(err)
	}
	return k.Address
}

func utxo(seq uint32, n byte, amount uint64) *signerv1.TxInput {
	return &signerv1.TxInput{PrevTxid: chainhash.Hash{n, byte(seq)}.String(), PrevVout: 0, Sequence: 0xfffffffd, Derivation: p2wpkh(seq), Amount: amount}
}

func toAddr(a string, amount uint64) *signerv1.TxOutput {
	return &signerv1.TxOutput{Amount: amount, To: &signerv1.TxOutput_Address{Address: a}}
}

func toOwned(seq uint32, amount uint64) *signerv1.TxOutput {
	return &signerv1.TxOutput{Amount: amount, To: &signerv1.TxOutput_Owned{Owned: p2wpkh(seq)}}
}

func (e *env) breq(ins []*signerv1.TxInput, outs ...*signerv1.TxOutput) *signerv1.SignBitcoinLikeRequest {
	return &signerv1.SignBitcoinLikeRequest{
		Ctx: &signerv1.SignContext{KeyId: e.keyID, RequestId: "r"}, Chain: signerv1.Chain_CHAIN_BITCOIN,
		Version: 2, Inputs: ins, Outputs: outs,
	}
}

func (e *env) mustSignBTC(r *signerv1.SignBitcoinLikeRequest) *signerv1.SignBitcoinLikeResponse {
	e.t.Helper()
	resp, err := e.sign.SignBitcoinLike(context.Background(), r)
	if err != nil {
		e.t.Fatalf("sign: %v", err)
	}
	var tx wire.MsgTx
	if err := tx.Deserialize(bytes.NewReader(resp.SignedTx)); err != nil || len(tx.TxIn) != len(r.Inputs) || len(tx.TxOut) != len(r.Outputs) {
		e.t.Fatalf("signed tx: %v", err)
	}
	return resp
}

const extBTC = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"

func TestBTCAllowed(t *testing.T) {
	e := newEnv(t)
	// consolidate two UTXOs of one hot address
	r := e.mustSignBTC(e.breq([]*signerv1.TxInput{utxo(3, 1, 60_000), utxo(3, 2, 40_000)}, toOwned(3, 99_000)))
	if r.Fee != 1_000 {
		t.Fatalf("fee %d", r.Fee)
	}
	// payout from the processing wallet with change back to it
	e.mustSignBTC(e.breq([]*signerv1.TxInput{utxo(0, 3, 100_000)}, toAddr(extBTC, 70_000), toOwned(0, 29_000)))
}

func TestBTCRefused(t *testing.T) {
	e := newEnv(t)
	cases := map[string]struct {
		r    *signerv1.SignBitcoinLikeRequest
		rule string
	}{
		"hot to external": {e.breq([]*signerv1.TxInput{utxo(3, 1, 60_000)}, toAddr(extBTC, 50_000)), "withdrawal.not_approved"},
		"processing + hot inputs to external": {e.breq([]*signerv1.TxInput{utxo(0, 1, 60_000), utxo(3, 2, 60_000)},
			toAddr(extBTC, 100_000)), "withdrawal.not_approved"},
		"fee above the cap": {e.breq([]*signerv1.TxInput{utxo(3, 1, 200_000)}, toOwned(3, 100_000)), "fee.cap_exceeded"},
		// value between hot addresses would be counted as a deposit
		"hot -> another hot": {e.breq([]*signerv1.TxInput{utxo(3, 1, 60_000)}, toOwned(5, 59_000)), "owned_destination.hot_to_hot"},
		"two hot addresses -> one of them": {e.breq([]*signerv1.TxInput{utxo(3, 1, 60_000), utxo(4, 2, 40_000)},
			toOwned(3, 99_000)), "owned_destination.hot_to_hot"},
	}
	for name, c := range cases {
		if _, err := e.sign.SignBitcoinLike(context.Background(), c.r); rule(err) != c.rule {
			t.Errorf("%s: got %v, want rule %s", name, err, c.rule)
		}
	}

	bad := map[string]*signerv1.SignBitcoinLikeRequest{
		"ltc address":         e.breq([]*signerv1.TxInput{utxo(3, 1, 60_000)}, toAddr("ltc1qjmxnz78nmc8nq77wuxh25n2es7rzm5c2rkk4wh", 50_000)),
		"output above inputs": e.breq([]*signerv1.TxInput{utxo(3, 1, 60_000)}, toOwned(3, 70_000)),
		"input of another chain": e.breq([]*signerv1.TxInput{{
			PrevTxid: chainhash.Hash{1}.String(), Amount: 1,
			Derivation: &signerv1.Derivation{Chain: signerv1.Chain_CHAIN_EVM},
		}}, toOwned(5, 1)),
		"P2PKH without prev_tx": e.breq([]*signerv1.TxInput{{
			PrevTxid: chainhash.Hash{1}.String(), Amount: 10_000,
			Derivation: &signerv1.Derivation{Chain: signerv1.Chain_CHAIN_BITCOIN, AddressType: signerv1.AddressType_ADDRESS_TYPE_P2PKH, Sequence: 3},
		}}, &signerv1.TxOutput{Amount: 9_000, To: &signerv1.TxOutput_Owned{Owned: &signerv1.Derivation{
			Chain: signerv1.Chain_CHAIN_BITCOIN, AddressType: signerv1.AddressType_ADDRESS_TYPE_P2PKH, Sequence: 3}}}),
		"output without destination": e.breq([]*signerv1.TxInput{utxo(3, 1, 60_000)}, &signerv1.TxOutput{Amount: 1}),
	}
	for name, r := range bad {
		if _, err := e.sign.SignBitcoinLike(context.Background(), r); !isInvalid(err) {
			t.Errorf("%s: got %v, want ErrInvalidArgument", name, err)
		}
	}
}

func TestBTCColdListAndApproval(t *testing.T) {
	e := newEnv(t)
	e.enrollTOTP()

	cold := e.btcAddr(900)
	list, err := e.policy.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_BITCOIN, []string{cold}, e.code())
	if err != nil {
		t.Fatal(err)
	}
	r := e.breq([]*signerv1.TxInput{utxo(3, 1, 60_000), utxo(4, 2, 40_000)}, toAddr(cold, 99_000))
	r.Ctx.ColdList = list
	e.mustSignBTC(r)

	r2 := e.breq([]*signerv1.TxInput{utxo(3, 3, 60_000)}, toAddr(cold, 30_000), toAddr(extBTC, 29_000))
	r2.Ctx.ColdList = list
	if _, err := e.sign.SignBitcoinLike(context.Background(), r2); rule(err) != "cold_list.destination_not_listed" {
		t.Fatalf("one output not on the list: %v", err)
	}

	if _, err := e.policy.ApproveWithdrawal(context.Background(), &signerv1.ApproveWithdrawalRequest{
		KeyId: e.keyID, RequestId: "w1", Chain: signerv1.Chain_CHAIN_BITCOIN, From: p2wpkh(3),
		Destination: extBTC, Amount: big.NewInt(50_000).Bytes(), TotpCode: e.code(),
	}); err != nil {
		t.Fatal(err)
	}
	w := e.breq([]*signerv1.TxInput{utxo(3, 4, 80_000)}, toAddr(extBTC, 50_000), toOwned(3, 29_000))
	w.Ctx.RequestId = "w1"
	e.mustSignBTC(w)
	e.mustSignBTC(w) // the same transaction again

	other := e.breq([]*signerv1.TxInput{utxo(3, 4, 80_000)}, toAddr(extBTC, 50_000), toOwned(3, 28_000)) // another fee
	other.Ctx.RequestId = "w1"
	if _, err := e.sign.SignBitcoinLike(context.Background(), other); rule(err) != "withdrawal.already_used" {
		t.Fatalf("second transaction for one approval: %v", err)
	}

	two := e.breq([]*signerv1.TxInput{utxo(3, 5, 80_000)}, toAddr(extBTC, 25_000), toAddr(cold, 25_000))
	two.Ctx.RequestId = "w1"
	if _, err := e.sign.SignBitcoinLike(context.Background(), two); rule(err) != "withdrawal.not_approved" {
		t.Fatalf("two external outputs with an approval: %v", err)
	}
}

func isInvalid(err error) bool { return errors.Is(err, ErrInvalidArgument) }
