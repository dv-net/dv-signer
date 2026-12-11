package sign

import (
	"bytes"
	"context"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/btcsuite/btcd/wire"
	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/derive"
	"github.com/dv-net/dv-signer/internal/policy"
	"github.com/dv-net/dv-signer/internal/sign/evm"
)

func TestEVMRefundRateLimited(t *testing.T) {
	e := newEnv(t)
	external := common.HexToAddress("0x9999999999999999999999999999999999999999")
	tx := func(nonce uint64) []byte {
		b, _ := types.NewTx(&types.DynamicFeeTx{ChainID: big.NewInt(1), Nonce: nonce, GasTipCap: big.NewInt(1), GasFeeCap: big.NewInt(1e9),
			Gas: 21000, To: &external, Value: big.NewInt(777)}).MarshalBinary()
		return b
	}
	refund := func(requestID string, nonce uint64) *signerv1.SignEVMRequest {
		r := e.req(1, 5, tx(nonce), nil)
		r.Ctx.RequestId = requestID
		r.Ctx.Purpose = signerv1.SignPurpose_SIGN_PURPOSE_REFUND
		return r
	}

	// without the refund purpose it is a withdrawal and needs an approval
	w := refund("w", 1)
	w.Ctx.Purpose = signerv1.SignPurpose_SIGN_PURPOSE_WITHDRAWAL
	if _, err := e.sign.SignEVM(context.Background(), w); rule(err) != "withdrawal.not_approved" {
		t.Fatalf("withdrawal: %v", err)
	}

	e.mustSign(refund("r1", 1))
	e.mustSign(refund("r1", 1)) // fee bump of the same refund takes no slot
	if _, err := e.sign.SignEVM(context.Background(), refund("r1", 2)); rule(err) != "refund.already_used" {
		t.Fatalf("another tx for the same refund: %v", err)
	}

	var rl *policy.RateLimitError
	_, err := e.sign.SignEVM(context.Background(), refund("r2", 3))
	if !errors.As(err, &rl) || !rl.Until.Equal(e.now.Add(time.Hour)) {
		t.Fatalf("second refund within the interval: %v", err)
	}

	e.now = e.now.Add(time.Hour)
	e.mustSign(refund("r2", 3))
}

func TestBTCRefundVerified(t *testing.T) {
	e := newEnv(t)
	net := e.keys.Network()
	script := func(addr string) []byte {
		s, _, err := derive.ParseAddress(derive.ChainBitcoin, net, addr)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	ser := func(tx *wire.MsgTx) []byte {
		var b bytes.Buffer
		if err := tx.Serialize(&b); err != nil {
			t.Fatal(err)
		}
		return b.Bytes()
	}
	sender := "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
	other := "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"

	// the sender's funding transaction and the deposit from it to our address at sequence 5
	funding := wire.NewMsgTx(2)
	funding.AddTxIn(wire.NewTxIn(&wire.OutPoint{Index: 3}, nil, nil))
	funding.AddTxOut(wire.NewTxOut(500_000, script(sender)))
	funding.AddTxOut(wire.NewTxOut(400_000, script(other)))
	fundingHash := funding.TxHash()

	deposit := wire.NewMsgTx(2)
	deposit.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&fundingHash, 0), nil, nil))
	deposit.AddTxOut(wire.NewTxOut(300_000, script(e.btcAddr(5))))
	deposit.AddTxOut(wire.NewTxOut(190_000, script(sender)))
	depositHash := deposit.TxHash()

	depositInput := &signerv1.TxInput{PrevTxid: depositHash.String(), PrevVout: 0, Sequence: 0xfffffffd, Derivation: p2wpkh(5), Amount: 300_000}
	refund := func(src *signerv1.RefundSource, ins []*signerv1.TxInput, outs ...*signerv1.TxOutput) *signerv1.SignBitcoinLikeRequest {
		r := e.breq(ins, outs...)
		r.Ctx.Purpose = signerv1.SignPurpose_SIGN_PURPOSE_REFUND
		r.RefundSource = src
		return r
	}
	src := &signerv1.RefundSource{SourceTx: ser(deposit), SenderPrevTxs: [][]byte{ser(funding)}}

	// to the sender, at most the deposit, change to our address: no TOTP, no rate limit
	e.mustSignBTC(refund(src, []*signerv1.TxInput{depositInput, utxo(5, 1, 50_000)}, toAddr(sender, 290_000), toOwned(5, 59_000)))
	e.mustSignBTC(refund(src, []*signerv1.TxInput{depositInput}, toAddr(sender, 299_000)))

	cases := []struct {
		name string
		req  *signerv1.SignBitcoinLikeRequest
		want string
	}{
		{"not the sender", refund(src, []*signerv1.TxInput{depositInput}, toAddr(other, 299_000)), "refund.not_to_sender"},
		{"more than the deposit", refund(src, []*signerv1.TxInput{depositInput, utxo(5, 1, 50_000)}, toAddr(sender, 340_000)), "refund.exceeds_deposit"},
		{"does not spend the deposit", refund(src, []*signerv1.TxInput{utxo(5, 1, 300_000)}, toAddr(sender, 299_000)), "refund.source_not_spent"},
		{"two external outputs", refund(src, []*signerv1.TxInput{depositInput}, toAddr(sender, 150_000), toAddr(other, 149_000)), "refund.one_output"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := e.sign.SignBitcoinLike(context.Background(), tc.req); rule(err) != tc.want {
				t.Fatalf("got %v, want %s", err, tc.want)
			}
		})
	}

	t.Run("several senders", func(t *testing.T) {
		mixed := deposit.Copy()
		mixed.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&fundingHash, 1), nil, nil))
		h := mixed.TxHash()
		in := &signerv1.TxInput{PrevTxid: h.String(), Sequence: 0xfffffffd, Derivation: p2wpkh(5), Amount: 300_000}
		r := refund(&signerv1.RefundSource{SourceTx: ser(mixed), SenderPrevTxs: [][]byte{ser(funding)}}, []*signerv1.TxInput{in}, toAddr(sender, 299_000))
		if _, err := e.sign.SignBitcoinLike(context.Background(), r); rule(err) != "refund.several_senders" {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("a forged previous transaction", func(t *testing.T) {
		forged := funding.Copy()
		forged.TxOut[0].PkScript = script(other)
		r := refund(&signerv1.RefundSource{SourceTx: ser(deposit), SenderPrevTxs: [][]byte{ser(forged)}}, []*signerv1.TxInput{depositInput}, toAddr(other, 299_000))
		if _, err := e.sign.SignBitcoinLike(context.Background(), r); !errors.Is(err, ErrInvalidArgument) {
			t.Fatalf("got %v", err)
		}
	})

	t.Run("without the source it needs an approval", func(t *testing.T) {
		if _, err := e.sign.SignBitcoinLike(context.Background(), refund(nil, []*signerv1.TxInput{depositInput}, toAddr(sender, 299_000))); rule(err) != "withdrawal.not_approved" {
			t.Fatalf("got %v", err)
		}
	})
}

// One refund slot covers one transaction and its fee bumps only: the same request id
// and nonce from another address, to another recipient or for another amount is refused.
func TestEVMRefundSlotBoundToTransaction(t *testing.T) {
	e := newEnv(t)
	a := common.HexToAddress("0x9999999999999999999999999999999999999999")
	b := common.HexToAddress("0x8888888888888888888888888888888888888888")
	token := common.HexToAddress("0xdAC17F958D2ee523a2206206994597C13D831ec7")
	refund := func(seq uint32, raw []byte) *signerv1.SignEVMRequest {
		r := e.req(1, seq, raw, nil)
		r.Ctx.RequestId = "r1"
		r.Ctx.Purpose = signerv1.SignPurpose_SIGN_PURPOSE_REFUND
		return r
	}
	native := func(to common.Address, value, feeCap int64) []byte {
		raw, _ := types.NewTx(&types.DynamicFeeTx{ChainID: big.NewInt(1), Nonce: 0, GasTipCap: big.NewInt(1), GasFeeCap: big.NewInt(feeCap),
			Gas: 21000, To: &to, Value: big.NewInt(value)}).MarshalBinary()
		return raw
	}

	e.mustSign(refund(3, native(a, 777, 1e9)))
	e.mustSign(refund(3, native(a, 777, 2e9))) // fee bump

	cases := map[string]*signerv1.SignEVMRequest{
		"another sender":    refund(4, native(a, 777, 1e9)),
		"another recipient": refund(3, native(b, 777, 1e9)),
		"another amount":    refund(3, native(a, 778, 1e9)),
		"token instead":     refund(3, erc20Nonce(token, a, 777, 0)),
	}
	for name, r := range cases {
		if _, err := e.sign.SignEVM(context.Background(), r); rule(err) != "refund.already_used" {
			t.Errorf("%s: got %v, want refund.already_used", name, err)
		}
	}
}

func erc20Nonce(token, to common.Address, amount int64, nonce uint64) []byte {
	data := append([]byte{}, evm.SelectorTransfer[:]...)
	data = append(data, common.LeftPadBytes(to.Bytes(), 32)...)
	data = append(data, common.LeftPadBytes(big.NewInt(amount).Bytes(), 32)...)
	raw, _ := types.NewTx(&types.DynamicFeeTx{ChainID: big.NewInt(1), Nonce: nonce, GasTipCap: big.NewInt(1), GasFeeCap: big.NewInt(1e9),
		Gas: 65000, To: &token, Value: big.NewInt(0), Data: data}).MarshalBinary()
	return raw
}
