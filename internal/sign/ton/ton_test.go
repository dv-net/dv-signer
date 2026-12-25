package ton

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/xssnick/tonutils-go/tvm/cell"

	"github.com/dv-net/dv-signer/internal/derive"
)

const abandon = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

var now = time.Unix(1_800_000_000, 0)

// vector is a message built and signed by @ton/ton (WalletContractV5R1, mainnet) with the
// keys of the abandon mnemonic.
type vector struct {
	Name           string
	Sequence       uint32
	Kind           string
	Seqno          uint32
	Amount         string
	ValidUntil     int64  `json:"valid_until"`
	Wallet         string `json:"wallet"`
	Processing     string `json:"processing"`
	JettonWallet   string `json:"jetton_wallet"`
	Destination    string
	UnsignedBody   string `json:"unsigned_body"`
	BodyHash       string `json:"body_hash"`
	NormalizedHash string `json:"normalized_hash"`
}

func vectors(t *testing.T) []vector {
	t.Helper()
	raw, err := os.ReadFile("testdata/wallet_v5r1.json")
	if err != nil {
		t.Fatal(err)
	}
	var v []vector
	if err := json.Unmarshal(raw, &v); err != nil || len(v) == 0 {
		t.Fatalf("vectors: %v", err)
	}
	return v
}

func account(t *testing.T, s string) derive.TONAccount {
	t.Helper()
	a, err := derive.ParseTON(s, derive.Mainnet)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func parse(t *testing.T, c *cell.Cell) (*Tx, error) {
	t.Helper()
	return Parse(c.ToBOC(), derive.TONWalletID(derive.Mainnet), now)
}

func wantRule(t *testing.T, err error, rule string) {
	t.Helper()
	var re *RefusedError
	if !errors.As(err, &re) || re.Rule != rule {
		t.Fatalf("got %v, want rule %s", err, rule)
	}
}

func TestVectors(t *testing.T) {
	seed, err := derive.Seed([]byte(abandon), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range vectors(t) {
		t.Run(v.Name, func(t *testing.T) {
			boc, err := hex.DecodeString(v.UnsignedBody)
			if err != nil {
				t.Fatal(err)
			}
			// @ton/ton does not limit valid_until of the first message
			tx, err := Parse(boc, derive.TONWalletID(derive.Mainnet), time.Unix(v.ValidUntil-60, 0))
			if err != nil {
				t.Fatal(err)
			}
			if tx.Amount.String() != v.Amount || tx.Seqno != v.Seqno || tx.ValidUntil.Unix() != v.ValidUntil || tx.Destination != account(t, v.Destination) {
				t.Fatalf("decoded %+v", tx)
			}
			wallet := account(t, v.Wallet)
			master, known := Master(wallet, tx.JettonWallet, derive.Mainnet)
			if v.Kind == "j" {
				if tx.Kind != KindJetton || tx.JettonWallet != account(t, v.JettonWallet) || tx.ResponseTo != account(t, v.Processing) || tx.Attached.Int64() != 50_000_000 {
					t.Fatalf("decoded %+v", tx)
				}
				if !known || master != jettons[0].master {
					t.Fatal("the USDT wallet is not recognized")
				}
			} else if tx.Kind != KindNative || known {
				t.Fatalf("decoded %+v", tx)
			}

			key, err := derive.DeriveKey(seed, derive.Path{Chain: derive.ChainTON}, v.Sequence)
			if err != nil {
				t.Fatal(err)
			}
			if key.Address != v.Wallet {
				t.Fatalf("wallet %s, want %s", key.Address, v.Wallet)
			}
			signed, hash, err := Sign(tx, key.Private, wallet)
			if err != nil {
				t.Fatal(err)
			}
			if hash != v.NormalizedHash {
				t.Fatalf("message hash %s, want %s", hash, v.NormalizedHash)
			}
			root, err := cell.FromBOC(signed)
			if err != nil {
				t.Fatal(err)
			}
			// the last reference is the signed body, a state init may precede it
			refs := int(root.RefsNum())
			if want := map[bool]int{true: 2, false: 1}[v.Seqno == 0]; refs != want {
				t.Fatalf("%d references, want %d", refs, want)
			}
			body, err := root.PeekRef(refs - 1)
			if err != nil {
				t.Fatal(err)
			}
			if hex.EncodeToString(body.Hash()) != v.BodyHash {
				t.Fatal("the signed body differs from @ton/ton")
			}
		})
	}
}

func testTx(kind Kind) *Tx {
	tx := &Tx{
		Kind: kind, WalletID: derive.TONWalletID(derive.Mainnet), Seqno: 1, ValidUntil: now.Add(time.Minute),
		Destination: derive.TONAccount{Hash: [32]byte{1}}, Amount: big.NewInt(1000), Attached: big.NewInt(50_000_000),
		JettonWallet: derive.TONAccount{Hash: [32]byte{2}}, ResponseTo: derive.TONAccount{Hash: [32]byte{3}},
	}
	return tx
}

func mustBuild(t *testing.T, tx *Tx) *cell.Cell {
	t.Helper()
	c, err := tx.build()
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestRefusedFields(t *testing.T) {
	for name, c := range map[string]struct {
		change func(*Tx)
		rule   string
	}{
		"other wallet id":    {func(tx *Tx) { tx.WalletID = derive.TONWalletID(derive.Testnet) }, "ton.wallet_id"},
		"expired":            {func(tx *Tx) { tx.ValidUntil = now }, "ton.expired"},
		"valid for too long": {func(tx *Tx) { tx.ValidUntil = now.Add(time.Hour) }, "ton.expiration_too_far"},
	} {
		t.Run(name, func(t *testing.T) {
			tx := testTx(KindNative)
			c.change(tx)
			_, err := parse(t, mustBuild(t, tx))
			wantRule(t, err, c.rule)
		})
	}
	for name, change := range map[string]func(*Tx){
		"zero amount":   func(tx *Tx) { tx.Amount = new(big.Int) },
		"zero attached": func(tx *Tx) { tx.Attached = new(big.Int) },
		"workchain":     func(tx *Tx) { tx.Destination.Workchain = 5 },
	} {
		t.Run(name, func(t *testing.T) {
			tx := testTx(KindJetton)
			change(tx)
			if _, err := parse(t, mustBuild(t, tx)); !errors.Is(err, ErrMalformed) {
				t.Fatalf("got %v", err)
			}
		})
	}
}

// message is an internal message with changeable parts.
type message struct {
	flags uint64 // int_msg_info, ihr_disabled, bounce, bounced
	extra uint64
	init  uint64
	body  *cell.Cell
	bits  bool // body is inline
}

func (m message) build() *cell.Cell {
	b := cell.BeginCell().MustStoreUInt(m.flags, 4).MustStoreUInt(0, 2).
		MustStoreAddr(addr(derive.TONAccount{Hash: [32]byte{1}})).MustStoreCoins(1000).
		MustStoreUInt(m.extra, 1).MustStoreUInt(0, 4+4).MustStoreUInt(0, 32).MustStoreUInt(0, 64).MustStoreUInt(m.init, 1)
	switch {
	case m.body == nil:
		return b.MustStoreUInt(0, 1).EndCell()
	case m.bits:
		return b.MustStoreUInt(0, 1).MustStoreBuilder(m.body.ToBuilder()).EndCell()
	default:
		return b.MustStoreUInt(1, 1).MustStoreRef(m.body).EndCell()
	}
}

func action(prev *cell.Cell, mode uint64, msg *cell.Cell) *cell.Cell {
	return cell.BeginCell().MustStoreUInt(opSendMsg, 32).MustStoreUInt(mode, 8).MustStoreRef(prev).MustStoreRef(msg).EndCell()
}

func body(op uint64, actions *cell.Cell, tail *cell.Builder) *cell.Cell {
	return cell.BeginCell().MustStoreUInt(op, 32).MustStoreUInt(uint64(derive.TONWalletID(derive.Mainnet)), 32).
		MustStoreUInt(uint64(now.Add(time.Minute).Unix()), 32).MustStoreUInt(1, 32).
		MustStoreUInt(1, 1).MustStoreRef(actions).MustStoreBuilder(tail).EndCell()
}

func TestRefusedStructure(t *testing.T) {
	empty := cell.BeginCell().EndCell()
	plain := message{flags: 0b0100}.build()
	noExt := func() *cell.Builder { return cell.BeginCell().MustStoreUInt(0, 1) }

	if _, err := parse(t, body(opSignedExternal, action(empty, sendMode, plain), noExt())); err != nil {
		t.Fatalf("the base message must be accepted: %v", err)
	}

	comment := cell.BeginCell().MustStoreUInt(0, 32).MustStoreSlice([]byte("memo"), 32).EndCell()
	for name, c := range map[string]*cell.Cell{
		"second action":       body(opSignedExternal, action(action(empty, sendMode, plain), sendMode, plain), noExt()),
		"carry all balance":   body(opSignedExternal, action(empty, 128+2, plain), noExt()),
		"destroy the account": body(opSignedExternal, action(empty, 128+32+2, plain), noExt()),
		"extra currency":      body(opSignedExternal, action(empty, sendMode, message{flags: 0b0100, extra: 1}.build()), noExt()),
		"inline comment":      body(opSignedExternal, action(empty, sendMode, message{flags: 0b0100, body: comment, bits: true}.build()), noExt()),
		"add an extension": body(opSignedExternal, action(empty, sendMode, plain), cell.BeginCell().MustStoreUInt(1, 1).
			MustStoreUInt(2, 8).MustStoreAddr(addr(derive.TONAccount{Hash: [32]byte{9}}))),
		"trailing reference": body(opSignedExternal, action(empty, sendMode, plain), noExt().MustStoreRef(comment)),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := parse(t, c)
			wantRule(t, err, "ton.not_canonical")
		})
	}

	_, err := parse(t, body(opSignedExternal, action(empty, sendMode, message{flags: 0b0100, body: comment}.build()), noExt()))
	wantRule(t, err, "ton.call_not_allowed")

	if _, err := parse(t, body(0x73696e74, action(empty, sendMode, plain), noExt())); !errors.Is(err, ErrMalformed) {
		t.Fatalf("internal signed request: %v", err)
	}
	for _, b := range [][]byte{nil, {1, 2, 3}, empty.ToBOC(), bytes.Repeat([]byte{0xb5}, maxBodySize+1)} {
		if _, err := Parse(b, 0, now); !errors.Is(err, ErrMalformed) {
			t.Fatalf("%x: %v", b[:min(len(b), 8)], err)
		}
	}
}

// Every changed bit of a jetton transfer either changes a decoded field or is refused.
func TestJettonBodyIsStrict(t *testing.T) {
	tx := testTx(KindJetton)
	transfer := func(query, custom, forward, payload uint64) *cell.Cell {
		return cell.BeginCell().MustStoreUInt(opJettonTransfer, 32).MustStoreUInt(query, 64).MustStoreBigCoins(tx.Amount).
			MustStoreAddr(addr(tx.Destination)).MustStoreAddr(addr(tx.ResponseTo)).MustStoreUInt(custom, 1).
			MustStoreCoins(forward).MustStoreUInt(payload, 1).EndCell()
	}
	build := func(b *cell.Cell) *cell.Cell {
		return body(opSignedExternal, action(cell.BeginCell().EndCell(), sendMode, message{flags: 0b0110, body: b}.build()), cell.BeginCell().MustStoreUInt(0, 1))
	}
	if _, err := parse(t, build(transfer(0, 0, jettonForwardAmount, 0))); err != nil {
		t.Fatal(err)
	}
	for name, b := range map[string]*cell.Cell{
		"query id":        transfer(1, 0, jettonForwardAmount, 0),
		"custom payload":  transfer(0, 1, jettonForwardAmount, 0),
		"forward amount":  transfer(0, 0, 40_000_000, 0),
		"forward payload": transfer(0, 0, jettonForwardAmount, 1),
	} {
		_, err := parse(t, build(b))
		if err == nil {
			t.Fatalf("%s: accepted", name)
		}
		wantRule(t, err, "ton.not_canonical")
	}
}

func FuzzParse(f *testing.F) {
	for _, k := range []Kind{KindNative, KindJetton} {
		c, err := testTx(k).build()
		if err != nil {
			f.Fatal(err)
		}
		f.Add(c.ToBOC())
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		tx, err := Parse(b, derive.TONWalletID(derive.Mainnet), now)
		if err == nil && (tx.Amount.Sign() <= 0 || tx.body == nil) {
			t.Fatalf("accepted %+v", tx)
		}
	})
}
