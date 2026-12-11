// Package btclike builds and signs BTC, LTC, DOGE and BCH transactions.
//
// The signer builds the transaction itself from the request fields; there is
// no foreign serialized transaction to decode. Every input is spent by one of
// the owner's keys, whose script the signer derives:
//
//   - P2PKH (BTC, LTC, DOGE): legacy sighash, which does not commit to the
//     amount, so the previous transaction is required and checked;
//   - P2SH-P2WPKH (BIP49), P2WPKH: BIP143;
//   - P2TR key path: BIP341, SIGHASH_DEFAULT;
//   - BCH P2PKH: BIP143-style sighash with SIGHASH_ALL|FORKID (0x41).
//
// Signatures are what dv-processing produces (btcd txscript, RFC 6979), so
// transactions are byte-identical; P2SH-P2WPKH is done per BIP49 (walletsdk's
// P2SH signing does not match its own BIP49 addresses). Every non-BCH input is
// verified by the btcd script engine after signing.
package btclike

import (
	"bytes"
	"errors"
	"fmt"
	"math"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/ecdsa"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg/chainhash"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"

	"github.com/dv-net/dv-signer/internal/derive"
)

const (
	MaxInputs  = 500
	MaxOutputs = 500

	sigHashForkID = 0x40
	bchSigHash    = txscript.SigHashAll | sigHashForkID // 0x41
)

// ErrMalformed: the request does not describe a valid transaction.
var ErrMalformed = errors.New("malformed bitcoin-like transaction")

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, args...))
}

// Spend is one input with the key that spends it.
type Spend struct {
	PrevTxID string // hex, explorer order
	Vout     uint32
	Sequence uint32
	Path     derive.Path
	Key      *derive.Key
	Amount   uint64
	PrevTx   []byte
}

// Output is an output script and its value.
type Output struct {
	Amount uint64
	Script []byte
}

// Tx is the transaction to sign.
type Tx struct {
	Chain    derive.Chain
	Version  int32
	LockTime uint32
	Spends   []Spend
	Outputs  []Output
}

// Result of signing.
type Result struct {
	Signed []byte
	TxID   string
	// UnsignedTxID is the hash of the transaction without signatures: equal
	// to TxID for segwit/taproot, stable across re-signing for any type.
	UnsignedTxID string
	Fee          uint64
}

// NeedsPrevTx reports whether an input's signature does not commit to its amount.
func NeedsPrevTx(p derive.Path) bool {
	switch p.Chain {
	case derive.ChainDogecoin:
		return true
	case derive.ChainBitcoin, derive.ChainLitecoin:
		return p.AddressType == derive.AddressTypeP2PKH
	default:
		return false
	}
}

// Sign builds, signs and (except BCH) verifies the transaction.
func Sign(t Tx) (*Result, error) {
	if t.Version != 1 && t.Version != 2 {
		return nil, malformed("version must be 1 or 2")
	}
	if len(t.Spends) == 0 || len(t.Spends) > MaxInputs {
		return nil, malformed("1..%d inputs", MaxInputs)
	}
	if len(t.Outputs) == 0 || len(t.Outputs) > MaxOutputs {
		return nil, malformed("1..%d outputs", MaxOutputs)
	}

	tx := wire.NewMsgTx(t.Version)
	tx.LockTime = t.LockTime
	fetcher := txscript.NewMultiPrevOutFetcher(nil)
	scripts := make([][]byte, len(t.Spends))
	seen := make(map[wire.OutPoint]bool, len(t.Spends))

	var in, out uint64
	for i, s := range t.Spends {
		if s.Path.Chain != t.Chain {
			return nil, malformed("input %d: key of another chain", i)
		}
		h, err := chainhash.NewHashFromStr(s.PrevTxID)
		if err != nil || len(s.PrevTxID) != 2*chainhash.HashSize {
			return nil, malformed("input %d: prev_txid must be 64 hex characters", i)
		}
		op := wire.OutPoint{Hash: *h, Index: s.Vout}
		if seen[op] {
			return nil, malformed("input %d: outpoint %s is spent twice", i, op)
		}
		seen[op] = true

		if s.Amount == 0 || s.Amount > math.MaxInt64 {
			return nil, malformed("input %d: amount out of range", i)
		}
		if in+s.Amount < in || in+s.Amount > math.MaxInt64 {
			return nil, malformed("inputs overflow")
		}
		in += s.Amount

		script, err := derive.PkScript(s.Path, s.Key.Public)
		if err != nil {
			return nil, fmt.Errorf("input %d: %w", i, err)
		}
		scripts[i] = script

		switch {
		case NeedsPrevTx(s.Path) && len(s.PrevTx) == 0:
			return nil, malformed("input %d: prev_tx is required for %s P2PKH", i, s.Path.Chain)
		case len(s.PrevTx) != 0:
			if err := checkPrevTx(s.PrevTx, op, script, s.Amount); err != nil {
				return nil, fmt.Errorf("input %d: %w", i, err)
			}
		}

		tx.AddTxIn(&wire.TxIn{PreviousOutPoint: op, Sequence: s.Sequence})
		fetcher.AddPrevOut(op, wire.NewTxOut(int64(s.Amount), script))
	}

	for i, o := range t.Outputs {
		if o.Amount == 0 || o.Amount > math.MaxInt64 {
			return nil, malformed("output %d: amount out of range", i)
		}
		if out+o.Amount < out || out+o.Amount > math.MaxInt64 {
			return nil, malformed("outputs overflow")
		}
		out += o.Amount
		tx.AddTxOut(wire.NewTxOut(int64(o.Amount), o.Script))
	}
	if out > in {
		return nil, malformed("outputs (%d) exceed inputs (%d)", out, in)
	}

	unsigned := tx.TxHash().String()
	sigHashes := txscript.NewTxSigHashes(tx, fetcher)

	for i, s := range t.Spends {
		if err := signInput(t.Chain, tx, i, s, scripts[i], sigHashes); err != nil {
			return nil, fmt.Errorf("sign input %d: %w", i, err)
		}
	}

	if t.Chain != derive.ChainBitcoinCash {
		for i, s := range t.Spends {
			vm, err := txscript.NewEngine(scripts[i], tx, i, txscript.StandardVerifyFlags, nil, sigHashes, int64(s.Amount), fetcher)
			if err != nil {
				return nil, fmt.Errorf("verify input %d: %w", i, err)
			}
			if err := vm.Execute(); err != nil {
				return nil, fmt.Errorf("verify input %d: %w", i, err)
			}
		}
	}

	var buf bytes.Buffer
	if err := tx.Serialize(&buf); err != nil {
		return nil, err
	}
	return &Result{Signed: buf.Bytes(), TxID: tx.TxHash().String(), UnsignedTxID: unsigned, Fee: in - out}, nil
}

func signInput(chain derive.Chain, tx *wire.MsgTx, i int, s Spend, script []byte, sigHashes *txscript.TxSigHashes) error {
	priv, _ := btcec.PrivKeyFromBytes(s.Key.Private)
	amount := int64(s.Amount)

	switch {
	case chain == derive.ChainBitcoinCash:
		hash, err := txscript.CalcWitnessSigHash(script, sigHashes, bchSigHash, tx, i, amount)
		if err != nil {
			return err
		}
		sig := append(ecdsa.Sign(priv, hash).Serialize(), byte(bchSigHash))
		tx.TxIn[i].SignatureScript, err = txscript.NewScriptBuilder().AddData(sig).AddData(s.Key.Public).Script()
		return err

	case chain == derive.ChainDogecoin || s.Path.AddressType == derive.AddressTypeP2PKH:
		sigScript, err := txscript.SignatureScript(tx, i, script, txscript.SigHashAll, priv, true)
		if err != nil {
			return err
		}
		tx.TxIn[i].SignatureScript = sigScript
		return nil

	case s.Path.AddressType == derive.AddressTypeP2SHP2WPKH:
		program := append([]byte{txscript.OP_0, txscript.OP_DATA_20}, btcutil.Hash160(s.Key.Public)...)
		w, err := txscript.WitnessSignature(tx, sigHashes, i, amount, program, txscript.SigHashAll, priv, true)
		if err != nil {
			return err
		}
		tx.TxIn[i].Witness = w
		tx.TxIn[i].SignatureScript, err = txscript.NewScriptBuilder().AddData(program).Script()
		return err

	case s.Path.AddressType == derive.AddressTypeP2WPKH:
		w, err := txscript.WitnessSignature(tx, sigHashes, i, amount, script, txscript.SigHashAll, priv, true)
		if err != nil {
			return err
		}
		tx.TxIn[i].Witness = w
		return nil

	case s.Path.AddressType == derive.AddressTypeP2TR:
		w, err := txscript.TaprootWitnessSignature(tx, sigHashes, i, amount, script, txscript.SigHashDefault, priv)
		if err != nil {
			return err
		}
		tx.TxIn[i].Witness = w
		return nil
	}
	return derive.ErrUnsupportedPath
}

// checkPrevTx: the previous transaction must hash to the outpoint's txid and
// pay amount to the derived script at the outpoint's index.
func checkPrevTx(raw []byte, op wire.OutPoint, script []byte, amount uint64) error {
	var prev wire.MsgTx
	if err := prev.Deserialize(bytes.NewReader(raw)); err != nil {
		return malformed("prev_tx: %v", err)
	}
	if prev.TxHash() != op.Hash {
		return malformed("prev_tx does not hash to prev_txid")
	}
	if int(op.Index) >= len(prev.TxOut) {
		return malformed("prev_tx has no output %d", op.Index)
	}
	po := prev.TxOut[op.Index]
	if !bytes.Equal(po.PkScript, script) {
		return malformed("prev_tx output %d does not pay to the key", op.Index)
	}
	if po.Value < 0 || uint64(po.Value) != amount {
		return malformed("prev_tx output %d is %d, request says %d", op.Index, po.Value, amount)
	}
	return nil
}
