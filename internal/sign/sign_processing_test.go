package sign

import (
	"context"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/sign/tron"
)

// The processing wallet pays out anywhere without TOTP, so a transfer into it from
// another address of the key is not an owned transfer: otherwise hot -> processing
// -> anywhere empties the hot wallets without a code. It needs the processing
// address on the cold list or an approved withdrawal.

func TestEVMToProcessingNeedsColdList(t *testing.T) {
	e := newEnv(t)
	e.enrollTOTP()
	token := common.HexToAddress("0xdAC17F958D2ee523a2206206994597C13D831ec7")

	for name, r := range map[string]*signerv1.SignEVMRequest{
		"native": e.req(1, 3, native(1, e.addr(0), 21000, 1e9), owned(0)),
		"erc20":  e.req(1, 3, erc20(1, token, e.addr(0)), owned(0)),
	} {
		if _, err := e.sign.SignEVM(context.Background(), r); rule(err) != "withdrawal.not_approved" {
			t.Errorf("%s hot -> processing without a list: %v", name, err)
		}
	}

	// still owned: processing -> hot (gas top-up)
	e.mustSign(e.req(1, 0, native(1, e.addr(3), 21000, 1e9), owned(3)))

	list, err := e.policy.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_EVM, []string{e.addr(0).Hex()}, e.code())
	if err != nil {
		t.Fatal(err)
	}
	r := e.req(1, 3, erc20(1, token, e.addr(0)), owned(0))
	r.Ctx.ColdList = list
	e.mustSign(r)
}

func TestTronToProcessingNeedsColdList(t *testing.T) {
	e := newEnv(t)
	e.enrollTOTP()

	for name, raw := range map[string][]byte{
		"trx":   e.trx(3, e.tronAddr(0), 1_000_000),
		"trc20": e.trc20(3, e.tronAddr(0), 30_000_000),
	} {
		if _, err := e.sign.SignTron(context.Background(), e.treq(3, raw, tronOwned(0))); rule(err) != "withdrawal.not_approved" {
			t.Errorf("%s hot -> processing without a list: %v", name, err)
		}
	}

	// resources move no funds: delegation to the processing wallet stays owned
	e.mustSignTron(e.treq(3, e.delegate(3, e.tronAddr(0)), tronOwned(0)))
	// value between hot addresses would be a deposit; processing -> hot only TRX
	for name, c := range map[string]struct {
		r    *signerv1.SignTronRequest
		rule string
	}{
		"hot -> hot trx":          {e.treq(3, e.trx(3, e.tronAddr(5), 1_000_000), tronOwned(5)), "owned_destination.hot_to_hot"},
		"hot -> hot trc20":        {e.treq(3, e.trc20(3, e.tronAddr(5), 30_000_000), tronOwned(5)), "owned_destination.hot_to_hot"},
		"processing -> hot trc20": {e.treq(0, e.trc20(0, e.tronAddr(5), 30_000_000), tronOwned(5)), "owned_destination.token_to_hot"},
	} {
		if _, err := e.sign.SignTron(context.Background(), c.r); rule(err) != c.rule {
			t.Errorf("%s: got %v, want %s", name, err, c.rule)
		}
	}
	e.mustSignTron(e.treq(0, e.trx(0, e.tronAddr(5), 1_000_000), tronOwned(5))) // fees / activation

	list, err := e.policy.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_TRON, []string{tron.Address(e.tronAddr(0))}, e.code())
	if err != nil {
		t.Fatal(err)
	}
	r := e.treq(3, e.trx(3, e.tronAddr(0), 1_000_000), tronOwned(0))
	r.Ctx.ColdList = list
	e.mustSignTron(r)
}

func TestBTCToProcessingNeedsColdList(t *testing.T) {
	e := newEnv(t)
	e.enrollTOTP()

	cases := map[string]*signerv1.SignBitcoinLikeRequest{
		"hot -> processing": e.breq([]*signerv1.TxInput{utxo(3, 1, 60_000)}, toOwned(0, 59_000)),
		"hot -> processing with change": e.breq([]*signerv1.TxInput{utxo(3, 2, 60_000)},
			toOwned(3, 30_000), toOwned(0, 29_000)),
		"processing and hot inputs -> processing": e.breq([]*signerv1.TxInput{utxo(0, 3, 60_000), utxo(3, 4, 60_000)},
			toOwned(0, 119_000)),
	}
	for name, r := range cases {
		if _, err := e.sign.SignBitcoinLike(context.Background(), r); rule(err) != "withdrawal.not_approved" {
			t.Errorf("%s: %v", name, err)
		}
	}

	// still owned: consolidation of one address; payout with change back to the processing wallet
	e.mustSignBTC(e.breq([]*signerv1.TxInput{utxo(3, 5, 60_000), utxo(3, 9, 10_000)}, toOwned(3, 69_000)))
	e.mustSignBTC(e.breq([]*signerv1.TxInput{utxo(0, 6, 100_000)}, toAddr(extBTC, 70_000), toOwned(0, 29_000)))

	list, err := e.policy.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_BITCOIN, []string{e.btcAddr(0)}, e.code())
	if err != nil {
		t.Fatal(err)
	}
	r := e.breq([]*signerv1.TxInput{utxo(3, 7, 60_000), utxo(4, 8, 40_000)}, toOwned(0, 99_000))
	r.Ctx.ColdList = list
	e.mustSignBTC(r)

	// or a TOTP-approved transfer into it
	if _, err := e.policy.ApproveWithdrawal(context.Background(), &signerv1.ApproveWithdrawalRequest{
		KeyId: e.keyID, RequestId: "w1", Chain: signerv1.Chain_CHAIN_BITCOIN, From: p2wpkh(3),
		Destination: e.btcAddr(0), Amount: big.NewInt(59_000).Bytes(), TotpCode: e.code(),
	}); err != nil {
		t.Fatal(err)
	}
	w := e.breq([]*signerv1.TxInput{utxo(3, 9, 60_000)}, toOwned(0, 59_000))
	w.Ctx.RequestId = "w1"
	e.mustSignBTC(w)
}
