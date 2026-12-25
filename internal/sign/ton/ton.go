// Package ton decodes and signs messages of TON wallets v5r1 for the signer.
//
// The signer never signs a hash: it decodes the unsigned wallet message body,
// rebuilds it from the decoded fields and signs only if both are the same cell.
// Anything it does not understand (a second action, extensions, another send
// mode, a comment, a state init of the recipient) changes the cell and is refused.
//
// Exactly one of these transfers is allowed per message:
//
//   - GRAM: an internal message without a body;
//   - jetton (TEP-74): a transfer without custom payload and comment, sent to the
//     sender's jetton wallet with GRAM attached for fees.
//
// A jetton transfer names the jetton wallet, not the jetton. For known jettons the
// signer computes the address of the sender's jetton wallet itself and so proves
// which jetton is moved; for the others Token is empty.
package ton

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/xssnick/tonutils-go/address"
	"github.com/xssnick/tonutils-go/tvm/cell"

	"github.com/dv-net/dv-signer/internal/derive"
)

// Kind of an understood transfer.
type Kind int

const (
	KindNative Kind = iota + 1
	KindJetton
)

func (k Kind) String() string {
	switch k {
	case KindNative:
		return "gram_transfer"
	case KindJetton:
		return "jetton_transfer"
	default:
		return "unknown"
	}
}

const (
	opSignedExternal = 0x7369676e // wallet v5: "sign"
	opSendMsg        = 0x0ec3c86d // out_action send_msg
	opJettonTransfer = 0x0f8a7ea5 // TEP-74

	// Fees are paid from the balance (1), errors of the action are ignored (2): the
	// wallet v5 refuses external messages without the latter.
	sendMode = 3

	// GRAM forwarded to the recipient of a jetton with the notification, in nanograms.
	jettonForwardAmount = 1

	maxBodySize = 4096
	maxTTL      = 15 * time.Minute
)

// ErrMalformed: not a v5r1 message body.
var ErrMalformed = errors.New("malformed ton wallet message")

// RefusedError is a well-formed message the signer does not sign by rule.
type RefusedError struct {
	Rule   string
	Detail string
}

func (e *RefusedError) Error() string { return e.Rule + ": " + e.Detail }

func refuse(rule, format string, args ...any) error {
	return &RefusedError{Rule: rule, Detail: fmt.Sprintf(format, args...)}
}

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, args...))
}

// Tx is a decoded message.
type Tx struct {
	Kind       Kind
	WalletID   uint32
	Seqno      uint32
	ValidUntil time.Time
	// Bounce is the bounce flag of the internal message.
	Bounce bool
	// Destination receives the value: for a jetton its new owner, not a jetton wallet.
	Destination derive.TONAccount
	// Amount in nanograms or in the units of the jetton.
	Amount *big.Int

	// JettonWallet the transfer is sent to, Attached nanograms and ResponseTo, which
	// receives what is left of them. Jetton transfers only.
	JettonWallet derive.TONAccount
	Attached     *big.Int
	ResponseTo   derive.TONAccount

	body *cell.Cell
}

// Parse decodes the BoC of an unsigned body. walletID is the only wallet id allowed,
// now bounds valid_until.
func Parse(boc []byte, walletID uint32, now time.Time) (*Tx, error) {
	if len(boc) == 0 || len(boc) > maxBodySize {
		return nil, malformed("body must be 1..%d bytes", maxBodySize)
	}
	root, err := cell.FromBOC(boc)
	if err != nil {
		return nil, malformed("%v", err)
	}
	tx, err := decode(root)
	if err != nil {
		return nil, err
	}
	built, err := tx.build()
	if err != nil {
		return nil, malformed("%v", err)
	}
	if !bytes.Equal(built.Hash(), root.Hash()) {
		return nil, refuse("ton.not_canonical", "only one plain GRAM or jetton transfer is allowed: no comment, payload, state init, extension or other action")
	}
	tx.body = built

	if tx.WalletID != walletID {
		return nil, refuse("ton.wallet_id", "wallet id %d is not the wallet of the key (%d)", tx.WalletID, walletID)
	}
	if !tx.ValidUntil.After(now) {
		return nil, refuse("ton.expired", "valid_until %s is in the past", tx.ValidUntil.UTC().Format(time.RFC3339))
	}
	if tx.ValidUntil.After(now.Add(maxTTL)) {
		return nil, refuse("ton.expiration_too_far", "valid_until %s is more than %s ahead", tx.ValidUntil.UTC().Format(time.RFC3339), maxTTL)
	}
	if tx.Amount.Sign() <= 0 || (tx.Kind == KindJetton && tx.Attached.Sign() <= 0) {
		return nil, malformed("amounts must be positive")
	}
	return tx, nil
}

// decode reads the fields; what it skips or misreads is caught by the comparison with
// the rebuilt body in Parse.
func decode(root *cell.Cell) (*Tx, error) {
	r := reader{}
	s := r.parse(root)
	if op := r.uint(s, 32); r.err == nil && op != opSignedExternal {
		return nil, malformed("op %08x is not a signed external request", op)
	}
	tx := &Tx{
		WalletID:   uint32(r.uint(s, 32)), //nolint:gosec // 32 bits
		ValidUntil: time.Unix(int64(r.uint(s, 32)), 0),
		Seqno:      uint32(r.uint(s, 32)), //nolint:gosec // 32 bits
	}
	r.uint(s, 1) // has basic actions

	list := r.parse(r.ref(s))
	r.ref(list)      // previous actions
	r.uint(list, 40) // op, mode
	msg := r.parse(r.ref(list))
	r.uint(msg, 2) // int_msg_info, ihr_disabled
	tx.Bounce = r.uint(msg, 1) == 1
	r.uint(msg, 1+2) // bounced, src addr_none
	dest := r.addr(msg)
	value := r.coins(msg)
	// extra currencies, ihr_fee, fwd_fee, created_lt, created_at, init
	r.uint(msg, 1+4+4)
	r.uint(msg, 64)
	r.uint(msg, 32+1)
	if r.uint(msg, 1) == 0 {
		tx.Kind, tx.Destination, tx.Amount = KindNative, dest, value
		return tx, r.failed()
	}

	b := r.parse(r.ref(msg))
	if op := r.uint(b, 32); r.err == nil && op != opJettonTransfer {
		return nil, refuse("ton.call_not_allowed", "only a jetton transfer may have a body (op %08x)", op)
	}
	r.uint(b, 64) // query id
	tx.Kind, tx.JettonWallet, tx.Attached = KindJetton, dest, value
	tx.Amount = r.coins(b)
	tx.Destination = r.addr(b)
	tx.ResponseTo = r.addr(b)
	return tx, r.failed()
}

// build is the only encoding the signer signs. dv-processing builds the same one.
func (tx *Tx) build() (*cell.Cell, error) {
	msg := cell.BeginCell().MustStoreUInt(0b01, 2).MustStoreBoolBit(tx.Bounce).MustStoreUInt(0, 1+2)
	dest, value := tx.Destination, tx.Amount
	if tx.Kind == KindJetton {
		dest, value = tx.JettonWallet, tx.Attached
	}
	if err := storeTransferHead(msg, dest, value); err != nil {
		return nil, err
	}

	if tx.Kind == KindJetton {
		body := cell.BeginCell().MustStoreUInt(opJettonTransfer, 32).MustStoreUInt(0, 64)
		if err := errors.Join(
			body.StoreBigCoins(tx.Amount),
			body.StoreAddr(addr(tx.Destination)),
			body.StoreAddr(addr(tx.ResponseTo)),
			body.StoreUInt(0, 1), // no custom payload
			body.StoreBigCoins(big.NewInt(jettonForwardAmount)),
			body.StoreUInt(0, 1), // empty forward payload
			msg.StoreUInt(1, 1),
			msg.StoreRef(body.EndCell()),
		); err != nil {
			return nil, err
		}
	} else if err := msg.StoreUInt(0, 1); err != nil {
		return nil, err
	}

	actions := cell.BeginCell().MustStoreUInt(opSendMsg, 32).MustStoreUInt(sendMode, 8).
		MustStoreRef(cell.BeginCell().EndCell()).MustStoreRef(msg.EndCell()).EndCell()

	return cell.BeginCell().
		MustStoreUInt(opSignedExternal, 32).
		MustStoreUInt(uint64(tx.WalletID), 32).
		MustStoreUInt(uint64(tx.ValidUntil.Unix()), 32). //nolint:gosec // decoded from 32 bits
		MustStoreUInt(uint64(tx.Seqno), 32).
		MustStoreUInt(1, 1).MustStoreRef(actions). // basic actions
		MustStoreUInt(0, 1).                       // no extended actions
		EndCell(), nil
}

func storeTransferHead(msg *cell.Builder, dest derive.TONAccount, value *big.Int) error {
	return errors.Join(
		msg.StoreAddr(addr(dest)),
		msg.StoreBigCoins(value),
		msg.StoreUInt(0, 1+4+4), // extra currencies, ihr_fee, fwd_fee
		msg.StoreUInt(0, 64),    // created_lt
		msg.StoreUInt(0, 32+1),  // created_at, state init
	)
}

// Sign signs the message with a 32-byte ed25519 seed. It returns the external message,
// ready to send, and its normalized hash (TEP-467, hex): explorers find the transaction
// by it. The first message of a wallet (seqno 0) deploys it.
func Sign(tx *Tx, privateKey []byte, wallet derive.TONAccount) (boc []byte, hash string, err error) {
	if len(privateKey) != ed25519.SeedSize {
		return nil, "", errors.New("private key: wrong size")
	}
	priv := ed25519.NewKeyFromSeed(privateKey)
	defer clear(priv)

	body := tx.body.ToBuilder()
	if err := body.StoreSlice(ed25519.Sign(priv, tx.body.Hash()), 512); err != nil {
		return nil, "", fmt.Errorf("signature: %w", err)
	}
	signed := body.EndCell()

	msg := cell.BeginCell().MustStoreUInt(0b10, 2).MustStoreUInt(0, 2).
		MustStoreAddr(addr(wallet)).MustStoreUInt(0, 4) // import fee
	normalized := msg.Copy().MustStoreUInt(0b01, 2).MustStoreRef(signed).EndCell()

	if tx.Seqno == 0 {
		init, err := stateInit(tx.WalletID, priv.Public().(ed25519.PublicKey)) //nolint:forcetypeassert // documented
		if err != nil {
			return nil, "", err
		}
		if !bytes.Equal(init.Hash(), wallet.Hash[:]) {
			return nil, "", errors.New("state init does not match the wallet address") // must never happen
		}
		msg.MustStoreUInt(0b11, 2).MustStoreRef(init)
	} else {
		msg.MustStoreUInt(0, 1)
	}
	external := msg.MustStoreUInt(1, 1).MustStoreRef(signed).EndCell()

	return external.ToBOC(), hex.EncodeToString(normalized.Hash()), nil
}

func stateInit(walletID uint32, pub ed25519.PublicKey) (*cell.Cell, error) {
	code, err := cell.FromBOC(walletCode)
	if err != nil {
		return nil, fmt.Errorf("wallet code: %w", err)
	}
	data := cell.BeginCell().
		MustStoreUInt(1, 1).                 // signature is allowed
		MustStoreUInt(0, 32).                // seqno
		MustStoreUInt(uint64(walletID), 32). // wallet id
		MustStoreSlice(pub, 256).            // public key
		MustStoreUInt(0, 1).                 // no extensions
		EndCell()
	return cell.BeginCell().MustStoreUInt(0b00110, 5).MustStoreRef(code).MustStoreRef(data).EndCell(), nil
}

func addr(a derive.TONAccount) *address.Address {
	return address.NewAddress(0, byte(a.Workchain), a.Hash[:])
}

// reader keeps the first error, so decode reads straight through.
type reader struct{ err error }

func (r *reader) fail(err error) {
	if r.err == nil && err != nil {
		r.err = err
	}
}

func (r *reader) failed() error {
	if r.err != nil {
		return malformed("%v", r.err)
	}
	return nil
}

func (r *reader) parse(c *cell.Cell) *cell.Slice {
	if r.err != nil || c == nil {
		r.fail(errors.New("missing cell"))
		return nil
	}
	s, err := c.BeginParse()
	r.fail(err)
	return s
}

func (r *reader) uint(s *cell.Slice, bits uint) uint64 {
	if r.err != nil {
		return 0
	}
	v, err := s.LoadUInt(bits)
	r.fail(err)
	return v
}

func (r *reader) ref(s *cell.Slice) *cell.Cell {
	if r.err != nil {
		return nil
	}
	c, err := s.LoadRefCell()
	r.fail(err)
	return c
}

func (r *reader) coins(s *cell.Slice) *big.Int {
	if r.err != nil {
		return new(big.Int)
	}
	v, err := s.LoadBigCoins()
	r.fail(err)
	if v == nil {
		return new(big.Int)
	}
	return v
}

func (r *reader) addr(s *cell.Slice) derive.TONAccount {
	var a derive.TONAccount
	if r.err != nil {
		return a
	}
	v, err := s.LoadAddr()
	r.fail(err)
	if r.err != nil {
		return a
	}
	if v.Type() != address.StdAddress || (v.Workchain() != 0 && v.Workchain() != -1) {
		r.fail(errors.New("address must be a standard one of the basechain or masterchain"))
		return a
	}
	a.Workchain = int8(v.Workchain()) //nolint:gosec // checked
	copy(a.Hash[:], v.Data())
	return a
}

// walletCode is the BoC of the official wallet v5r1 code; its hash is part of every
// address the signer derives (internal/derive).
var walletCode = mustHex("b5ee9c7241021401000281000114ff00f4a413f4bcf2c80b01020120020d020148030402dcd020d749c120915b8f6320d70b1f2082106578746ebd21821073696e74bdb0925f03e082106578746eba8eb48020d72101d074d721fa4030fa44f828fa443058bd915be0ed44d0810141d721f4058307f40e6fa1319130e18040d721707fdb3ce03120d749810280b99130e070e2100f020120050c020120060902016e07080019adce76a2684020eb90eb85ffc00019af1df6a2684010eb90eb858fc00201480a0b0017b325fb51341c75c875c2c7e00011b262fb513435c280200019be5f0f6a2684080a0eb90fa02c0102f20e011e20d70b1f82107369676ebaf2e08a7f0f01e68ef0eda2edfb218308d722028308d723208020d721d31fd31fd31fed44d0d200d31f20d31fd3ffd70a000af90140ccf9109a28945f0adb31e1f2c087df02b35007b0f2d0845125baf2e0855036baf2e086f823bbf2d0882292f800de01a47fc8ca00cb1f01cf16c9ed542092f80fde70db3cd81003f6eda2edfb02f404216e926c218e4c0221d73930709421c700b38e2d01d72820761e436c20d749c008f2e09320d74ac002f2e09320d71d06c712c2005230b0f2d089d74cd7393001a4e86c128407bbf2e093d74ac000f2e093ed55e2d20001c000915be0ebd72c08142091709601d72c081c12e25210b1e30f20d74a111213009601fa4001fa44f828fa443058baf2e091ed44d0810141d718f405049d7fc8ca0040048307f453f2e08b8e14038307f45bf2e08c22d70a00216e01b3b0f2d090e2c85003cf1612f400c9ed54007230d72c08248e2d21f2e092d200ed44d0d2005113baf2d08f54503091319c01810140d721d70a00f2e08ee2c8ca0058cf16c9ed5493f2c08de20010935bdb31e1d74cd0b4d6c35e")

func mustHex(s string) []byte {
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}
