package sign

import (
	"bytes"
	"context"
	"math/big"
	"testing"

	"github.com/btcsuite/btcd/wire"
	"github.com/ethereum/go-ethereum/common"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/derive"
)

// refundsOf signs one refund from the address at seq in every network where the signer
// can not prove the sender of the deposit.
func refundsOf(e *env, seq uint32, withdrawal bool) map[string]func() error {
	external := common.HexToAddress("0x9999999999999999999999999999999999999999")
	token := common.HexToAddress("0xdAC17F958D2ee523a2206206994597C13D831ec7")
	set := func(c *signerv1.SignContext, id string) {
		c.RequestId, c.Purpose = id, signerv1.SignPurpose_SIGN_PURPOSE_REFUND
		if withdrawal {
			c.Purpose = signerv1.SignPurpose_SIGN_PURPOSE_WITHDRAWAL
		}
	}
	evmTx := func(id string, raw []byte) func() error {
		return func() error {
			r := e.req(1, seq, raw, nil)
			set(r.Ctx, id)
			_, err := e.sign.SignEVM(context.Background(), r)
			return err
		}
	}
	tronTx := func(id string, raw []byte) func() error {
		return func() error {
			r := e.treq(seq, raw, nil)
			set(r.Ctx, id)
			_, err := e.sign.SignTron(context.Background(), r)
			return err
		}
	}
	return map[string]func() error{
		"evm native": evmTx("evm-native", native(1, external, 21000, 1e9)),
		"evm token":  evmTx("evm-token", erc20(1, token, external)),
		"tron trx":   tronTx("tron-trx", e.trx(seq, tronExternal, 2_000_000)),
		"tron token": tronTx("tron-token", e.trc20(seq, tronExternal, 50_000_000)),
	}
}

// The refund purpose must not be a way around processing_payout.
func TestRefundFromProcessingRefused(t *testing.T) {
	for _, payout := range []bool{false, true} {
		e := newEnv(t)
		e.sign.opts.ProcessingPayout = payout // RefundWithoutTOTP is on
		for name, sign := range refundsOf(e, 0, false) {
			if err := sign(); rule(err) != "refund.from_processing" {
				t.Errorf("payout %v, %s: %v", payout, name, err)
			}
		}
		// a refused refund does not take the slot of a real one
		if err := refundsOf(e, 5, false)["evm token"](); err != nil {
			t.Errorf("payout %v, hot wallet: %v", payout, err)
		}

		te := newTONEnv(t)
		te.sign.opts.ProcessingPayout = payout
		r := te.tonReq(0, te.usdt(0, tonExternal, 500, 1), nil)
		r.Ctx.RequestId, r.Ctx.Purpose = "a", signerv1.SignPurpose_SIGN_PURPOSE_REFUND
		te.refuseTON(r, "refund.from_processing")
	}
}

func TestRefundWithoutTOTPDisabled(t *testing.T) {
	e := newEnv(t)
	e.sign.opts.RefundWithoutTOTP = false
	for name, sign := range refundsOf(e, 5, false) {
		if err := sign(); rule(err) != "refund.totp_required" {
			t.Errorf("%s: %v", name, err)
		}
	}

	te := newTONEnv(t)
	te.sign.opts.RefundWithoutTOTP = false
	r := te.tonReq(3, te.usdt(3, tonExternal, 500, 1), nil)
	r.Ctx.RequestId, r.Ctx.Purpose = "a", signerv1.SignPurpose_SIGN_PURPOSE_REFUND
	te.refuseTON(r, "refund.totp_required")

	// a refund approved with TOTP is a withdrawal and is still signed
	e.enrollTOTP()
	if _, err := e.policy.ApproveWithdrawal(context.Background(), &signerv1.ApproveWithdrawalRequest{
		KeyId: e.keyID, RequestId: "evm-native", Chain: signerv1.Chain_CHAIN_EVM, EvmChainId: 1,
		From:        &signerv1.Derivation{Chain: signerv1.Chain_CHAIN_EVM, Sequence: 5},
		Destination: "0x9999999999999999999999999999999999999999", Amount: big.NewInt(12345).Bytes(), TotpCode: e.code(),
	}); err != nil {
		t.Fatal(err)
	}
	if err := refundsOf(e, 5, true)["evm native"](); err != nil {
		t.Errorf("approved refund: %v", err)
	}
}

// A BTC-like refund is proven by the source transaction, but it needs
// RefundWithoutTOTP too and never spends the processing wallet.
func TestBTCRefundPolicy(t *testing.T) {
	const sender = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4"
	e := newEnv(t)
	script := func(addr string) []byte {
		s, _, err := derive.ParseAddress(derive.ChainBitcoin, e.keys.Network(), addr)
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
	refund := func(seq uint32, extra ...*signerv1.TxInput) *signerv1.SignBitcoinLikeRequest {
		funding := wire.NewMsgTx(2)
		funding.AddTxIn(wire.NewTxIn(&wire.OutPoint{Index: 3}, nil, nil))
		funding.AddTxOut(wire.NewTxOut(500_000, script(sender)))
		fundingHash := funding.TxHash()
		deposit := wire.NewMsgTx(2)
		deposit.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&fundingHash, 0), nil, nil))
		deposit.AddTxOut(wire.NewTxOut(300_000, script(e.btcAddr(seq))))
		depositHash := deposit.TxHash()

		in := &signerv1.TxInput{PrevTxid: depositHash.String(), Sequence: 0xfffffffd, Derivation: p2wpkh(seq), Amount: 300_000}
		r := e.breq(append([]*signerv1.TxInput{in}, extra...), toAddr(sender, 299_000))
		r.Ctx.Purpose = signerv1.SignPurpose_SIGN_PURPOSE_REFUND
		r.RefundSource = &signerv1.RefundSource{SourceTx: ser(deposit), SenderPrevTxs: [][]byte{ser(funding)}}
		return r
	}

	e.mustSignBTC(refund(5))
	e.sign.opts.RefundWithoutTOTP = false
	if _, err := e.sign.SignBitcoinLike(context.Background(), refund(5)); rule(err) != "refund.totp_required" {
		t.Errorf("disabled: %v", err)
	}
	hidden := refund(0)
	hidden.Ctx.Purpose = signerv1.SignPurpose_SIGN_PURPOSE_PAYOUT // the source alone makes it a refund
	for name, r := range map[string]*signerv1.SignBitcoinLikeRequest{
		"processing":                  refund(0),
		"hot and a processing input":  refund(5, utxo(0, 1, 10_000)),
		"processing, not said refund": hidden,
	} {
		if _, err := e.sign.SignBitcoinLike(context.Background(), r); rule(err) != "refund.from_processing" {
			t.Errorf("%s: %v", name, err)
		}
	}
}
