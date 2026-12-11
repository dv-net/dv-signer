package sign

import (
	"bytes"
	"fmt"
	"math"

	"github.com/btcsuite/btcd/wire"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/sign/btclike"
)

// checkRefundSource verifies a BTC-like refund against its source transaction.
func checkRefundSource(src *signerv1.RefundSource, inputs []*signerv1.TxInput, inScripts [][]byte, externals []btclikeExternal) error {
	source, err := decodeTx(src.GetSourceTx())
	if err != nil {
		return fmt.Errorf("%w: refund_source.source_tx: %v", ErrInvalidArgument, err)
	}
	sourceID := source.TxHash().String()

	var depositScript []byte
	for i, in := range inputs {
		if in.GetPrevTxid() != sourceID {
			continue
		}
		if depositScript == nil {
			depositScript = inScripts[i]
		} else if !bytes.Equal(depositScript, inScripts[i]) {
			return deny("refund.several_deposit_addresses", "the refund spends source outputs of several addresses")
		}
	}
	if depositScript == nil {
		return deny("refund.source_not_spent", "the refund does not spend an output of the source transaction %s", sourceID)
	}

	var deposited uint64
	for _, o := range source.TxOut {
		if bytes.Equal(o.PkScript, depositScript) && o.Value > 0 {
			if uint64(o.Value) > math.MaxUint64-deposited {
				return fmt.Errorf("%w: refund_source.source_tx: amount overflow", ErrInvalidArgument)
			}
			deposited += uint64(o.Value)
		}
	}

	if len(src.GetSenderPrevTxs()) > btclike.MaxInputs {
		return fmt.Errorf("%w: refund_source.sender_prev_txs: at most %d", ErrInvalidArgument, btclike.MaxInputs)
	}
	prevs := make(map[wire.OutPoint][]byte)
	byHash := make(map[string]*wire.MsgTx, len(src.GetSenderPrevTxs()))
	for i, raw := range src.GetSenderPrevTxs() {
		prev, err := decodeTx(raw)
		if err != nil {
			return fmt.Errorf("%w: refund_source.sender_prev_txs[%d]: %v", ErrInvalidArgument, i, err)
		}
		byHash[prev.TxHash().String()] = prev
	}

	var sender []byte
	for i, in := range source.TxIn {
		op := in.PreviousOutPoint
		if op.Index == math.MaxUint32 && op.Hash == (wire.OutPoint{}).Hash {
			return deny("refund.coinbase_source", "the source transaction is a coinbase: it has no sender")
		}
		script, ok := prevs[op]
		if !ok {
			prev, found := byHash[op.Hash.String()]
			if !found {
				return fmt.Errorf("%w: refund_source: no previous transaction %s of source input %d", ErrInvalidArgument, op.Hash, i)
			}
			if int(op.Index) >= len(prev.TxOut) {
				return fmt.Errorf("%w: refund_source: transaction %s has no output %d", ErrInvalidArgument, op.Hash, op.Index)
			}
			script = prev.TxOut[op.Index].PkScript
			prevs[op] = script
		}
		if sender == nil {
			sender = script
		} else if !bytes.Equal(sender, script) {
			return deny("refund.several_senders", "the deposit was sent from several addresses: refund it with TOTP")
		}
	}
	if len(sender) == 0 {
		return deny("refund.no_sender", "the source transaction has no sender script")
	}

	if len(externals) != 1 {
		return deny("refund.one_output", "a refund pays exactly one external output, got %d", len(externals))
	}
	ext := externals[0]
	if !bytes.Equal(ext.script, sender) {
		return deny("refund.not_to_sender", "%s is not the sender of the deposit", ext.addr)
	}
	if ext.amount > deposited {
		return deny("refund.exceeds_deposit", "refund %d exceeds the deposit %d", ext.amount, deposited)
	}
	return nil
}

func decodeTx(raw []byte) (*wire.MsgTx, error) {
	if len(raw) == 0 {
		return nil, fmt.Errorf("empty")
	}
	tx := new(wire.MsgTx)
	if err := tx.Deserialize(bytes.NewReader(raw)); err != nil {
		return nil, err
	}
	return tx, nil
}
