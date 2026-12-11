package sign

import (
	"context"
	"math/big"
	"testing"

	"github.com/ethereum/go-ethereum/common"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
)

func TestProcessingPayoutDisabled(t *testing.T) {
	e := newEnv(t)
	e.sign.opts.ProcessingPayout = false
	external := common.HexToAddress("0x9999999999999999999999999999999999999999")
	token := common.HexToAddress("0xdAC17F958D2ee523a2206206994597C13D831ec7")

	if _, err := e.sign.SignEVM(context.Background(), e.req(1, 0, native(1, external, 21000, 1e9), nil)); rule(err) != "withdrawal.not_approved" {
		t.Errorf("evm native: %v", err)
	}
	if _, err := e.sign.SignEVM(context.Background(), e.req(1, 0, erc20(1, token, external), nil)); rule(err) != "withdrawal.not_approved" {
		t.Errorf("evm erc20: %v", err)
	}
	if _, err := e.sign.SignTron(context.Background(), e.treq(0, e.trx(0, tronExternal, 2_000_000), nil)); rule(err) != "withdrawal.not_approved" {
		t.Errorf("tron trx: %v", err)
	}
	if _, err := e.sign.SignTron(context.Background(), e.treq(0, e.activate(0, tronActivator, tronExternal), nil)); rule(err) != "tron.resource_needs_owned_destination" {
		t.Errorf("tron activation: %v", err)
	}
	if _, err := e.sign.SignBitcoinLike(context.Background(), e.breq([]*signerv1.TxInput{utxo(0, 3, 100_000)}, toAddr(extBTC, 70_000), toOwned(0, 29_000))); rule(err) != "withdrawal.not_approved" {
		t.Errorf("btc: %v", err)
	}

	// Transfers to own addresses do not depend on the flag.
	e.mustSign(e.req(1, 0, native(1, e.addr(3), 21000, 1e9), owned(3)))
	e.mustSignTron(e.treq(0, e.activate(0, tronActivator, e.tronAddr(3)), tronOwned(3)))

	// An approved withdrawal from the processing wallet is still signed.
	e.enrollTOTP()
	if _, err := e.policy.ApproveWithdrawal(context.Background(), &signerv1.ApproveWithdrawalRequest{
		KeyId: e.keyID, RequestId: "payout-1", Chain: signerv1.Chain_CHAIN_EVM, EvmChainId: 1,
		From:        &signerv1.Derivation{Chain: signerv1.Chain_CHAIN_EVM, Sequence: 0},
		Destination: external.Hex(), Amount: big.NewInt(12345).Bytes(), TotpCode: e.code(),
	}); err != nil {
		t.Fatal(err)
	}
	r := e.req(1, 0, native(1, external, 21000, 1e9), nil)
	r.Ctx.RequestId = "payout-1"
	r.Ctx.Purpose = signerv1.SignPurpose_SIGN_PURPOSE_WITHDRAWAL
	e.mustSign(r)
}
