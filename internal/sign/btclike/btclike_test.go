package btclike

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"strings"
	"testing"

	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/wire"
	bchscript "github.com/gcash/bchd/txscript"
	bchwire "github.com/gcash/bchd/wire"

	"github.com/dv-net/dv-signer/internal/derive"
)

const abandon = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

// testdata/golden.json: transactions signed by dv-processing walletsdk
// TxBuilders (cmd/goldenbtc, branch chore/golden-vectors).
type goldenVector struct {
	Name        string `json:"name"`
	Chain       string `json:"chain"`
	AddressType string `json:"address_type"`
	Version     int32  `json:"version"`
	LockTime    uint32 `json:"lock_time"`
	TxSequence  uint32 `json:"tx_sequence"`
	Inputs      []struct {
		Sequence uint32 `json:"sequence"`
		PrevTxID string `json:"prev_txid"`
		PrevVout uint32 `json:"prev_vout"`
		Amount   uint64 `json:"amount"`
		PrevTx   string `json:"prev_tx"`
	} `json:"inputs"`
	Outputs []struct {
		Address string  `json:"address"`
		Owned   *uint32 `json:"owned_sequence"`
		Amount  uint64  `json:"amount"`
	} `json:"outputs"`
	SignedTx string `json:"signed_tx"`
	TxID     string `json:"txid"`
}

func path(t *testing.T, chain, addrType string) derive.Path {
	t.Helper()
	c := map[string]derive.Chain{"bitcoin": derive.ChainBitcoin, "litecoin": derive.ChainLitecoin, "dogecoin": derive.ChainDogecoin, "bitcoincash": derive.ChainBitcoinCash}[chain]
	at := derive.AddressTypeNone
	if c == derive.ChainBitcoin || c == derive.ChainLitecoin {
		at = map[string]derive.AddressType{"P2PKH": derive.AddressTypeP2PKH, "P2SH": derive.AddressTypeP2SHP2WPKH, "P2WPKH": derive.AddressTypeP2WPKH, "P2TR": derive.AddressTypeP2TR}[addrType]
	}
	return derive.Path{Chain: c, AddressType: at, Network: derive.Mainnet}
}

func key(t *testing.T, seed []byte, p derive.Path, seq uint32) *derive.Key {
	t.Helper()
	k, err := derive.DeriveKey(seed, p, seq)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestGoldenParity(t *testing.T) {
	data, err := os.ReadFile("testdata/golden.json")
	if err != nil {
		t.Fatal(err)
	}
	var vs []goldenVector
	if err := json.Unmarshal(data, &vs); err != nil {
		t.Fatal(err)
	}
	seed, _ := derive.Seed([]byte(abandon), nil)

	for _, v := range vs {
		p := path(t, v.Chain, v.AddressType)
		tx := Tx{Chain: p.Chain, Version: v.Version, LockTime: v.LockTime}
		for _, in := range v.Inputs {
			prev, _ := hex.DecodeString(in.PrevTx)
			tx.Spends = append(tx.Spends, Spend{
				PrevTxID: in.PrevTxID, Vout: in.PrevVout, Sequence: v.TxSequence,
				Path: p, Key: key(t, seed, p, in.Sequence), Amount: in.Amount, PrevTx: prev,
			})
		}
		for _, o := range v.Outputs {
			var script []byte
			if o.Owned != nil {
				script, err = derive.PkScript(p, key(t, seed, p, *o.Owned).Public)
			} else {
				script, _, err = derive.ParseAddress(p.Chain, p.Network, o.Address)
			}
			if err != nil {
				t.Fatalf("%s: output: %v", v.Name, err)
			}
			tx.Outputs = append(tx.Outputs, Output{Amount: o.Amount, Script: script})
		}

		res, err := Sign(tx)
		if err != nil {
			t.Fatalf("%s: %v", v.Name, err)
		}
		if p.Chain == derive.ChainBitcoinCash {
			// walletsdk signs BCH with BCH-Schnorr, the signer with ECDSA
			// (both consensus-valid): check with the BCH node's script engine.
			verifyBCH(t, v.Name, res.Signed, tx)
		} else {
			if res.TxID != v.TxID {
				t.Errorf("%s: txid %s, want %s", v.Name, res.TxID, v.TxID)
			}
			if got := hex.EncodeToString(res.Signed); got != v.SignedTx {
				t.Errorf("%s: signed tx differs from walletsdk\n got %s\nwant %s", v.Name, got, v.SignedTx)
			}
		}
		if res.Fee != v.Inputs[0].Amount+v.Inputs[1].Amount-v.Outputs[0].Amount-v.Outputs[1].Amount {
			t.Errorf("%s: fee %d", v.Name, res.Fee)
		}
	}
}

// fund builds a previous transaction paying amount to the key's script.
func fund(t *testing.T, p derive.Path, k *derive.Key, amount uint64, salt byte) (string, []byte) {
	t.Helper()
	script, err := derive.PkScript(p, k.Public)
	if err != nil {
		t.Fatal(err)
	}
	prev := wire.NewMsgTx(1)
	prev.AddTxIn(wire.NewTxIn(wire.NewOutPoint(&chainhash.Hash{salt}, 0), []byte{0x51}, nil))
	prev.AddTxOut(wire.NewTxOut(int64(amount), script))
	var b bytes.Buffer
	_ = prev.Serialize(&b)
	return prev.TxHash().String(), b.Bytes()
}

// P2SH-P2WPKH (BIP49) has no walletsdk vector: Sign verifies it with the btcd
// script engine, and a mixed-type transaction checks the sighash plumbing.
func TestP2SHAndMixedInputs(t *testing.T) {
	seed, _ := derive.Seed([]byte(abandon), nil)
	var spends []Spend
	for i, at := range []derive.AddressType{derive.AddressTypeP2SHP2WPKH, derive.AddressTypeP2PKH, derive.AddressTypeP2WPKH, derive.AddressTypeP2TR} {
		p := derive.Path{Chain: derive.ChainBitcoin, AddressType: at}
		k := key(t, seed, p, uint32(10+i))
		id, prev := fund(t, p, k, 50_000, byte(i+1))
		spends = append(spends, Spend{PrevTxID: id, Sequence: 0xfffffffd, Path: p, Key: k, Amount: 50_000, PrevTx: prev})
	}
	ext, _, _ := derive.ParseAddress(derive.ChainBitcoin, derive.Mainnet, "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")
	res, err := Sign(Tx{Chain: derive.ChainBitcoin, Version: 2, Spends: spends, Outputs: []Output{{Amount: 190_000, Script: ext}}})
	if err != nil {
		t.Fatal(err)
	}
	if res.Fee != 10_000 {
		t.Fatalf("fee %d", res.Fee)
	}
	// re-signing gives the same transaction (RFC 6979, deterministic Schnorr)
	again, err := Sign(Tx{Chain: derive.ChainBitcoin, Version: 2, Spends: spends, Outputs: []Output{{Amount: 190_000, Script: ext}}})
	if err != nil || !bytes.Equal(again.Signed, res.Signed) || again.UnsignedTxID != res.UnsignedTxID {
		t.Fatal("re-signing must be deterministic")
	}
}

func TestMalformed(t *testing.T) {
	seed, _ := derive.Seed([]byte(abandon), nil)
	p := derive.Path{Chain: derive.ChainBitcoin, AddressType: derive.AddressTypeP2PKH}
	k := key(t, seed, p, 3)
	id, prev := fund(t, p, k, 50_000, 1)
	other := key(t, seed, p, 4)
	_, otherPrev := fund(t, p, other, 50_000, 2)
	ext, _, _ := derive.ParseAddress(derive.ChainBitcoin, derive.Mainnet, "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq")

	base := func() Tx {
		return Tx{
			Chain: derive.ChainBitcoin, Version: 2,
			Spends:  []Spend{{PrevTxID: id, Path: p, Key: k, Amount: 50_000, PrevTx: prev}},
			Outputs: []Output{{Amount: 40_000, Script: ext}},
		}
	}
	if _, err := Sign(base()); err != nil {
		t.Fatalf("control: %v", err)
	}

	cases := map[string]func(*Tx){
		"no prev_tx for P2PKH":   func(x *Tx) { x.Spends[0].PrevTx = nil },
		"prev_tx of another tx":  func(x *Tx) { x.Spends[0].PrevTx = otherPrev },
		"lying about the amount": func(x *Tx) { x.Spends[0].Amount = 900_000 },
		"outputs exceed inputs":  func(x *Tx) { x.Outputs[0].Amount = 60_000 },
		"zero output":            func(x *Tx) { x.Outputs[0].Amount = 0 },
		"bad prev txid":          func(x *Tx) { x.Spends[0].PrevTxID = "abc" },
		"outpoint spent twice":   func(x *Tx) { x.Spends = append(x.Spends, x.Spends[0]) },
		"version 3":              func(x *Tx) { x.Version = 3 },
		"no outputs":             func(x *Tx) { x.Outputs = nil },
		"key of another chain":   func(x *Tx) { x.Spends[0].Path.Chain = derive.ChainLitecoin },
		"vout not in prev_tx":    func(x *Tx) { x.Spends[0].Vout = 1 },
	}
	for name, mutate := range cases {
		x := base()
		mutate(&x)
		_, err := Sign(x)
		if err == nil || (!errors.Is(err, ErrMalformed) && !strings.Contains(name, "another chain")) {
			t.Errorf("%s: got %v", name, err)
		}
	}
}

// verifyBCH runs every input through the bchd script engine (FORKID sighash).
func verifyBCH(t *testing.T, name string, signed []byte, tx Tx) {
	t.Helper()
	var btx bchwire.MsgTx
	if err := btx.Deserialize(bytes.NewReader(signed)); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	flags := bchscript.StandardVerifyFlags &^ bchscript.ScriptVerifyNativeIntrospection
	hashes := bchscript.NewTxSigHashes(&btx)
	for i, s := range tx.Spends {
		script, err := derive.PkScript(s.Path, s.Key.Public)
		if err != nil {
			t.Fatal(err)
		}
		vm, err := bchscript.NewEngine(script, &btx, i, flags, nil, hashes, nil, int64(s.Amount))
		if err != nil {
			t.Fatalf("%s: input %d: %v", name, i, err)
		}
		if err := vm.Execute(); err != nil {
			t.Fatalf("%s: input %d does not verify on BCH: %v", name, i, err)
		}
	}
}

// A BCH input with a wrong amount must not verify (FORKID commits to it).
func TestBCHAmountIsCommitted(t *testing.T) {
	seed, _ := derive.Seed([]byte(abandon), nil)
	p := derive.Path{Chain: derive.ChainBitcoinCash}
	k := key(t, seed, p, 3)
	id, _ := fund(t, p, k, 50_000, 1)
	ext, _, _ := derive.ParseAddress(derive.ChainBitcoinCash, derive.Mainnet, "qpm2qsznhks23z7629mms6s4cwef74vcwvy22gdx6a")
	lying := Tx{
		Chain: derive.ChainBitcoinCash, Version: 2,
		Spends:  []Spend{{PrevTxID: id, Path: p, Key: k, Amount: 40_000}}, // real amount 50_000
		Outputs: []Output{{Amount: 30_000, Script: ext}},
	}
	res, err := Sign(lying)
	if err != nil {
		t.Fatal(err)
	}
	var btx bchwire.MsgTx
	_ = btx.Deserialize(bytes.NewReader(res.Signed))
	script, _ := derive.PkScript(p, k.Public)
	vm, _ := bchscript.NewEngine(script, &btx, 0, bchscript.StandardVerifyFlags&^bchscript.ScriptVerifyNativeIntrospection, nil, bchscript.NewTxSigHashes(&btx), nil, 50_000)
	if err := vm.Execute(); err == nil {
		t.Fatal("a signature over a wrong amount must not verify against the real amount")
	}
}
