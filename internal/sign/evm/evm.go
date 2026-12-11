// Package evm decodes and signs EVM transactions for the signer.
//
// The signer never signs a hash: it decodes the unsigned transaction itself,
// classifies what it does and extracts the real destination. Only two kinds are
// understood: a native transfer and an ERC-20 transfer(address,uint256). Anything
// else (contract creation, other calls, blob and EIP-7702 set-code transactions)
// is refused.
//
// Signing is types.SignTx with types.LatestSignerForChainID, exactly like
// dv-processing does today (RFC 6979 deterministic signatures).
package evm

import (
	"bytes"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/ethereum/go-ethereum/common"
	"github.com/ethereum/go-ethereum/core/types"
	"github.com/ethereum/go-ethereum/crypto"
)

// Kind of an understood transaction.
type Kind int

const (
	KindNative Kind = iota + 1
	KindERC20Transfer
)

func (k Kind) String() string {
	switch k {
	case KindNative:
		return "native"
	case KindERC20Transfer:
		return "erc20_transfer"
	default:
		return "unknown"
	}
}

// SelectorTransfer is ERC-20 transfer(address,uint256).
var SelectorTransfer = [4]byte{0xa9, 0x05, 0x9c, 0xbb}

// ErrMalformed: the bytes are not a canonical unsigned transaction of an allowed type.
var ErrMalformed = errors.New("malformed unsigned transaction")

// RefusedError is a well-formed transaction the signer does not sign by rule.
type RefusedError struct {
	Rule   string // e.g. "evm.contract_creation"
	Detail string
}

func (e *RefusedError) Error() string { return e.Rule + ": " + e.Detail }

func refuse(rule, format string, args ...any) error {
	return &RefusedError{Rule: rule, Detail: fmt.Sprintf(format, args...)}
}

// Tx is a decoded unsigned transaction.
type Tx struct {
	tx *types.Transaction

	Kind Kind
	// Destination is who receives the value: tx.to for native, the calldata
	// recipient for ERC-20 (not the token contract).
	Destination common.Address
	// Token is the ERC-20 contract (tx.to); zero for native.
	Token common.Address
	// Amount in wei (native) or token base units (ERC-20).
	Amount *big.Int
	// MaxFee = gas * max fee per gas (gas price for legacy): the most the tx can burn.
	MaxFee *big.Int
	Nonce  uint64
}

// Parse decodes MarshalBinary() bytes of an unsigned transaction for chainID.
func Parse(raw []byte, chainID uint64) (*Tx, error) {
	var tx types.Transaction
	if err := tx.UnmarshalBinary(raw); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}

	switch tx.Type() {
	case types.LegacyTxType, types.AccessListTxType, types.DynamicFeeTxType:
	default:
		// blob (3) and EIP-7702 set-code (4): the latter can hand the account to any contract
		return nil, refuse("evm.tx_type", "transaction type %d is not allowed", tx.Type())
	}

	if v, r, s := tx.RawSignatureValues(); v.Sign() != 0 || r.Sign() != 0 || s.Sign() != 0 {
		return nil, fmt.Errorf("%w: transaction already carries a signature", ErrMalformed)
	}
	// Canonical encoding only: what we checked is exactly what we sign.
	if enc, err := tx.MarshalBinary(); err != nil || !bytes.Equal(enc, raw) {
		return nil, fmt.Errorf("%w: non-canonical encoding", ErrMalformed)
	}
	if tx.Type() != types.LegacyTxType && tx.ChainId().Cmp(new(big.Int).SetUint64(chainID)) != 0 {
		return nil, refuse("evm.chain_id", "transaction chain id %s does not match %d", tx.ChainId(), chainID)
	}

	to := tx.To()
	if to == nil {
		return nil, refuse("evm.contract_creation", "contract creation is not allowed")
	}

	p := &Tx{
		tx:     &tx,
		Nonce:  tx.Nonce(),
		MaxFee: new(big.Int).Mul(new(big.Int).SetUint64(tx.Gas()), tx.GasFeeCap()),
	}

	data := tx.Data()
	switch {
	case len(data) == 0:
		p.Kind, p.Destination, p.Amount = KindNative, *to, tx.Value()

	case len(data) >= 4 && [4]byte(data[:4]) == SelectorTransfer:
		// transfer(address to, uint256 amount): exactly 4 + 32 + 32 bytes,
		// the address word left-padded with zeros, no native value attached.
		if len(data) != 68 {
			return nil, refuse("evm.erc20_malformed", "transfer calldata must be 68 bytes, got %d", len(data))
		}
		if !bytes.Equal(data[4:16], make([]byte, 12)) {
			return nil, refuse("evm.erc20_malformed", "transfer recipient is not a 20-byte address")
		}
		if tx.Value().Sign() != 0 {
			return nil, refuse("evm.erc20_value", "token transfer must not carry native value")
		}
		p.Kind = KindERC20Transfer
		p.Token = *to
		p.Destination = common.BytesToAddress(data[16:36])
		p.Amount = new(big.Int).SetBytes(data[36:68])

	default:
		sel := data
		if len(sel) > 4 {
			sel = sel[:4]
		}
		return nil, refuse("evm.call_not_allowed", "only native transfers and ERC-20 transfer are allowed (selector %x)", sel)
	}
	return p, nil
}

// Address formats an address like dv-processing: lowercase 0x-hex.
func Address(a common.Address) string { return strings.ToLower(a.Hex()) }

// Sign signs the parsed transaction with a 32-byte secp256k1 private key.
// Returns MarshalBinary() of the signed tx, its hash and the sender address.
func Sign(p *Tx, chainID uint64, privateKey []byte) (signed []byte, hash string, from common.Address, err error) {
	// The ecdsa key is a Go heap object that can not be wiped reliably; it
	// becomes garbage right after this call. The caller zeroes privateKey.
	priv, err := crypto.ToECDSA(privateKey)
	if err != nil {
		return nil, "", common.Address{}, fmt.Errorf("private key: %w", err)
	}

	stx, err := types.SignTx(p.tx, types.LatestSignerForChainID(new(big.Int).SetUint64(chainID)), priv)
	if err != nil {
		return nil, "", common.Address{}, fmt.Errorf("sign: %w", err)
	}
	if signed, err = stx.MarshalBinary(); err != nil {
		return nil, "", common.Address{}, err
	}
	return signed, stx.Hash().Hex(), crypto.PubkeyToAddress(priv.PublicKey), nil
}
