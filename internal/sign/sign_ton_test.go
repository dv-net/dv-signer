package sign

import (
	"context"
	"encoding/hex"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/xssnick/tonutils-go/address"
	"github.com/xssnick/tonutils-go/tvm/cell"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/derive"
)

const (
	tonExternal = "UQCFJEP4WZ_mpdo0_kMEmsTgvrMHG7K_tWY16pQhKHwoOtFz"
	tonUSDT     = "0:b113a994b5024a16719f69139328eb759596c38a25f59028b146fecdc3621dfe"
)

func (e *env) tonAddr(seq uint32) string {
	e.t.Helper()
	k, err := derive.DeriveKey(e.seed, derive.Path{Chain: derive.ChainTON}, seq)
	if err != nil {
		e.t.Fatal(err)
	}
	return k.Address
}

func tonAddress(s string) *address.Address {
	a, err := derive.ParseTON(s, derive.Mainnet)
	if err != nil {
		panic(err)
	}
	return address.NewAddress(0, byte(a.Workchain), a.Hash[:])
}

type tonTransfer struct {
	to      string
	amount  int64
	seqno   uint64
	expires time.Duration

	// jetton transfers
	jettonWallet string
	attached     uint64
	response     string
}

func (e *env) ton(tr tonTransfer) []byte {
	to, value := tr.to, uint64(tr.amount)
	if tr.jettonWallet != "" {
		to, value = tr.jettonWallet, tr.attached
	}
	if tr.expires == 0 {
		tr.expires = time.Minute
	}
	msg := cell.BeginCell().MustStoreUInt(0b010000, 6).MustStoreAddr(tonAddress(to)).MustStoreCoins(value).
		MustStoreUInt(0, 1+4+4).MustStoreUInt(0, 64).MustStoreUInt(0, 32+1)
	if tr.jettonWallet != "" {
		msg.MustStoreUInt(1, 1).MustStoreRef(cell.BeginCell().MustStoreUInt(0x0f8a7ea5, 32).MustStoreUInt(0, 64).
			MustStoreBigCoins(big.NewInt(tr.amount)).MustStoreAddr(tonAddress(tr.to)).MustStoreAddr(tonAddress(tr.response)).
			MustStoreUInt(0, 1).MustStoreCoins(1).MustStoreUInt(0, 1).EndCell())
	} else {
		msg.MustStoreUInt(0, 1)
	}
	actions := cell.BeginCell().MustStoreUInt(0x0ec3c86d, 32).MustStoreUInt(3, 8).MustStoreRef(cell.BeginCell().EndCell()).MustStoreRef(msg.EndCell()).EndCell()
	return cell.BeginCell().MustStoreUInt(0x7369676e, 32).MustStoreUInt(uint64(derive.TONWalletID(derive.Mainnet)), 32).
		MustStoreUInt(uint64(e.now.Add(tr.expires).Unix()), 32).MustStoreUInt(tr.seqno, 32).
		MustStoreUInt(1, 1).MustStoreRef(actions).MustStoreUInt(0, 1).EndCell().ToBOC()
}

// usdtWallet is the USDT wallet of owner, checked against get_wallet_address on mainnet
// for other owners in TestUSDTWallet.
func usdtWallet(owner string) string {
	code, _ := hex.DecodeString("8f452d7a4dfd74066b682365177259ed05734435be76b5fd4bd5d8af2b7c3d68")
	lib, err := cell.BeginCell().MustStoreUInt(2, 8).MustStoreSlice(code, 256).EndCellSpecial(true)
	if err != nil {
		panic(err)
	}
	data := cell.BeginCell().MustStoreUInt(0, 8).MustStoreAddr(tonAddress(owner)).MustStoreAddr(tonAddress(tonUSDT)).EndCell()
	init := cell.BeginCell().MustStoreUInt(0b00110, 5).MustStoreRef(lib).MustStoreRef(data).EndCell()
	return "0:" + hex.EncodeToString(init.Hash())
}

func (e *env) usdt(from uint32, to string, amount int64, seqno uint64) []byte {
	return e.ton(tonTransfer{to: to, amount: amount, seqno: seqno, jettonWallet: usdtWallet(e.tonAddr(from)), attached: 50_000_000, response: e.tonAddr(0)})
}

func tonOwned(seq uint32) *signerv1.OwnedDestination {
	return &signerv1.OwnedDestination{Derivation: &signerv1.Derivation{Chain: signerv1.Chain_CHAIN_TON, Sequence: seq}}
}

func (e *env) tonReq(seq uint32, body []byte, own *signerv1.OwnedDestination) *signerv1.SignTONRequest {
	return &signerv1.SignTONRequest{Ctx: &signerv1.SignContext{KeyId: e.keyID, RequestId: "r"}, Sequence: seq, UnsignedBodyBoc: body, OwnedDestination: own}
}

func (e *env) mustSignTON(r *signerv1.SignTONRequest) *signerv1.SignTONResponse {
	e.t.Helper()
	resp, err := e.sign.SignTON(context.Background(), r)
	if err != nil {
		e.t.Fatalf("sign: %v", err)
	}
	if _, err := cell.FromBOC(resp.SignedMessageBoc); err != nil || len(resp.MessageHash) != 64 {
		e.t.Fatalf("signed message: %v, hash %q", err, resp.MessageHash)
	}
	return resp
}

func (e *env) refuseTON(r *signerv1.SignTONRequest, rule string) {
	e.t.Helper()
	_, err := e.sign.SignTON(context.Background(), r)
	var pe *PolicyError
	if !errors.As(err, &pe) || pe.Rule != rule {
		e.t.Fatalf("got %v, want rule %s", err, rule)
	}
}

func newTONEnv(t *testing.T) *env {
	t.Helper()
	return newEnvWith(t, []string{"evm", "tron", "btc", "ton"}, &signerv1.ProcessingWalletBinding{Chain: signerv1.Chain_CHAIN_TON})
}

func TestUSDTWallet(t *testing.T) {
	for owner, want := range map[string]string{
		"UQCFJEP4WZ_mpdo0_kMEmsTgvrMHG7K_tWY16pQhKHwoOtFz": "0:32081d54752b9340a75c777a94af0483f07329dd296eb4f915bb45e477b93f8a",
		"UQAyCB1UdSuTQKdcd3qUrwSD8HMp3SlutPkVu0Xkd7k_ior8": "0:1458b8896d06d9a268a5b7df135b51cb71d60393ac7512a3ae7377d7d7932fd7",
	} {
		if got := usdtWallet(owner); got != want {
			t.Fatalf("%s: %s, want %s", owner, got, want)
		}
	}
}

func TestTONProcessingWallet(t *testing.T) {
	e := newTONEnv(t)
	e.mustSignTON(e.tonReq(0, e.ton(tonTransfer{to: e.tonAddr(5), amount: 60_000_000}), tonOwned(5))) // fees to a hot address
	e.mustSignTON(e.tonReq(0, e.ton(tonTransfer{to: tonExternal, amount: 1}), nil))                   // payouts
	e.mustSignTON(e.tonReq(0, e.usdt(0, tonExternal, 1, 1), nil))

	e.refuseTON(e.tonReq(0, e.usdt(0, e.tonAddr(5), 1, 1), tonOwned(5)), "owned_destination.token_to_hot")
	e.refuseTON(e.tonReq(0, e.ton(tonTransfer{to: tonExternal, amount: 1}), tonOwned(5)), "owned_destination.mismatch")

	e.sign.opts.ProcessingPayout = false
	e.refuseTON(e.tonReq(0, e.ton(tonTransfer{to: tonExternal, amount: 1}), nil), "withdrawal.not_approved")
}

func TestTONHotWallet(t *testing.T) {
	e := newTONEnv(t)
	e.enrollTOTP()
	// the owner's list has the processing wallet: it pays out without TOTP
	list, err := e.policy.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_TON, []string{e.tonAddr(0)}, e.code())
	if err != nil {
		t.Fatal(err)
	}
	sweep := func(body []byte) *signerv1.SignTONRequest {
		r := e.tonReq(3, body, tonOwned(0))
		r.Ctx.ColdList = list
		return r
	}
	e.mustSignTON(sweep(e.usdt(3, e.tonAddr(0), 500, 1)))
	e.mustSignTON(sweep(e.ton(tonTransfer{to: e.tonAddr(0), amount: 500, seqno: 2})))
	e.refuseTON(e.tonReq(3, e.usdt(3, e.tonAddr(0), 500, 1), tonOwned(0)), "withdrawal.not_approved")
	// any jetton may be swept to the processing wallet
	other := tonTransfer{to: e.tonAddr(0), amount: 1, seqno: 1, jettonWallet: usdtWallet(tonExternal), attached: 50_000_000, response: e.tonAddr(3)}
	e.mustSignTON(sweep(e.ton(other)))

	e.refuseTON(e.tonReq(3, e.ton(tonTransfer{to: e.tonAddr(4), amount: 1}), tonOwned(4)), "owned_destination.hot_to_hot")
	e.refuseTON(e.tonReq(3, e.usdt(3, tonExternal, 500, 1), nil), "withdrawal.not_approved")

	tooMuch, thief := other, other
	tooMuch.attached = 100_000_001
	e.refuseTON(e.tonReq(3, e.ton(tooMuch), tonOwned(0)), "fee.cap_exceeded")
	thief.response = tonExternal
	e.refuseTON(e.tonReq(3, e.ton(thief), tonOwned(0)), "ton.response_destination")
	e.refuseTON(e.tonReq(3, e.ton(tonTransfer{to: e.tonAddr(0), amount: 1, expires: -time.Second}), tonOwned(0)), "ton.expired")

	rescue := e.tonReq(3, e.ton(tonTransfer{to: e.tonAddr(0), amount: 1}), tonOwned(0))
	rescue.Ctx.Purpose = signerv1.SignPurpose_SIGN_PURPOSE_RESCUE
	e.refuseTON(rescue, "rescue.not_supported_yet")
}

func TestTONNotEnabled(t *testing.T) {
	e := newEnv(t)
	e.refuseTON(e.tonReq(3, e.ton(tonTransfer{to: tonExternal, amount: 1}), nil), "ton.chain_not_allowed")
}

func (e *env) approveTON(request, token string, amount int64) {
	e.t.Helper()
	if _, err := e.policy.ApproveWithdrawal(context.Background(), &signerv1.ApproveWithdrawalRequest{
		KeyId: e.keyID, RequestId: request, Chain: signerv1.Chain_CHAIN_TON,
		From:        &signerv1.Derivation{Chain: signerv1.Chain_CHAIN_TON, Sequence: 3},
		Destination: "EQCFJEP4WZ_mpdo0_kMEmsTgvrMHG7K_tWY16pQhKHwoOoy2", Token: token,
		Amount: big.NewInt(amount).Bytes(), TotpCode: e.code(),
	}); err != nil {
		e.t.Fatal(err)
	}
}

func TestTONApprovedWithdrawal(t *testing.T) {
	e := newTONEnv(t)
	e.enrollTOTP()
	e.approveTON("r", tonUSDT, 500)

	// USDT was approved: neither another amount, nor GRAM, nor a wallet of an unknown jetton
	e.refuseTON(e.tonReq(3, e.usdt(3, tonExternal, 501, 7), nil), "withdrawal.mismatch")
	e.refuseTON(e.tonReq(3, e.ton(tonTransfer{to: tonExternal, amount: 500, seqno: 7}), nil), "withdrawal.mismatch")
	e.refuseTON(e.tonReq(3, e.ton(tonTransfer{
		to: tonExternal, amount: 500, seqno: 7, jettonWallet: usdtWallet(tonExternal), attached: 50_000_000, response: e.tonAddr(0),
	}), nil), "withdrawal.mismatch")

	first := e.mustSignTON(e.tonReq(3, e.usdt(3, tonExternal, 500, 7), nil))
	// expired: the same seqno may be signed again, another one may not
	e.now = e.now.Add(5 * time.Minute)
	if again := e.mustSignTON(e.tonReq(3, e.usdt(3, tonExternal, 500, 7), nil)); again.MessageHash == first.MessageHash {
		t.Fatal("the message was not renewed")
	}
	e.refuseTON(e.tonReq(3, e.usdt(3, tonExternal, 500, 8), nil), "withdrawal.already_used")
}

func TestTONApprovedNative(t *testing.T) {
	e := newTONEnv(t)
	e.enrollTOTP()
	e.approveTON("r", "", 500)
	e.refuseTON(e.tonReq(3, e.usdt(3, tonExternal, 500, 7), nil), "withdrawal.mismatch")
	e.mustSignTON(e.tonReq(3, e.ton(tonTransfer{to: tonExternal, amount: 499, seqno: 7}), nil)) // the fee is paid from the amount
}

func TestTONRefundRateLimit(t *testing.T) {
	e := newTONEnv(t)
	refund := func(id string, seqno uint64) *signerv1.SignTONRequest {
		r := e.tonReq(3, e.usdt(3, tonExternal, 500, seqno), nil)
		r.Ctx.RequestId, r.Ctx.Purpose = id, signerv1.SignPurpose_SIGN_PURPOSE_REFUND
		return r
	}
	e.mustSignTON(refund("a", 1))
	e.mustSignTON(refund("a", 1))
	if _, err := e.sign.SignTON(context.Background(), refund("b", 1)); err == nil {
		t.Fatal("a second refund in the interval must wait")
	}
}

func TestTONColdList(t *testing.T) {
	e := newTONEnv(t)
	e.enrollTOTP()
	list, err := e.policy.AttestColdWallets(context.Background(), e.keyID, signerv1.Chain_CHAIN_TON,
		[]string{"0:852443f8599fe6a5da34fe43049ac4e0beb3071bb2bfb56635ea9421287c283a"}, e.code())
	if err != nil {
		t.Fatal(err)
	}
	r := e.tonReq(3, e.usdt(3, tonExternal, 500, 1), nil)
	r.Ctx.ColdList = list
	e.mustSignTON(r)
	r = e.tonReq(3, e.ton(tonTransfer{to: tonUSDT, amount: 1}), nil)
	r.Ctx.ColdList = list
	e.refuseTON(r, "cold_list.destination_not_listed")
}
