package derive

import (
	"errors"
	"fmt"
	"strings"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
)

// ErrBadAddress: not a valid address of the chain and network.
var ErrBadAddress = errors.New("invalid address")

// PkScript returns the output script of a compressed public key for a BTC-like path.
func PkScript(p Path, compressedPub []byte) ([]byte, error) {
	pub, err := btcec.ParsePubKey(compressedPub)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	hash := btcutil.Hash160(pub.SerializeCompressed())

	switch p.Chain {
	case ChainBitcoinCash, ChainDogecoin:
		return p2pkh(hash), nil
	case ChainBitcoin, ChainLitecoin:
		switch p.AddressType {
		case AddressTypeP2PKH:
			return p2pkh(hash), nil
		case AddressTypeP2SHP2WPKH:
			redeem := append([]byte{txscript.OP_0, txscript.OP_DATA_20}, hash...)
			return append(append([]byte{txscript.OP_HASH160, txscript.OP_DATA_20}, btcutil.Hash160(redeem)...), txscript.OP_EQUAL), nil
		case AddressTypeP2WPKH:
			return append([]byte{txscript.OP_0, txscript.OP_DATA_20}, hash...), nil
		case AddressTypeP2TR:
			return append([]byte{txscript.OP_1, txscript.OP_DATA_32}, schnorr.SerializePubKey(txscript.ComputeTaprootKeyNoScript(pub))...), nil
		}
	}
	return nil, ErrUnsupportedPath
}

func p2pkh(hash []byte) []byte {
	return append(append([]byte{txscript.OP_DUP, txscript.OP_HASH160, txscript.OP_DATA_20}, hash...), txscript.OP_EQUALVERIFY, txscript.OP_CHECKSIG)
}

// ParseAddress decodes an address of a BTC-like chain into its output script
// and the canonical string the signer compares with (bech32 lowercase,
// base58 as is, BCH cashaddr lowercase without prefix). Accepted: P2PKH,
// P2SH, P2WPKH, P2WSH, P2TR (BCH and DOGE: P2PKH and P2SH). Bare public
// keys and unknown witness versions are refused.
func ParseAddress(chain Chain, net Network, s string) (script []byte, canonical string, err error) {
	s = strings.TrimSpace(s)
	if chain == ChainBitcoinCash {
		return parseCashAddr(net, s)
	}

	var params *chaincfg.Params
	switch {
	case chain == ChainBitcoin && net == Mainnet:
		params = btcMain
	case chain == ChainBitcoin:
		params = btcTest
	case chain == ChainLitecoin && net == Mainnet:
		params = ltcMain
	case chain == ChainLitecoin:
		params = ltcTest
	case chain == ChainDogecoin && net == Mainnet:
		params = dogMain
	case chain == ChainDogecoin:
		params = dogTest
	default:
		return nil, "", ErrUnsupportedPath
	}

	a, err := btcutil.DecodeAddress(s, params)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrBadAddress, err)
	}
	switch a.(type) {
	case *btcutil.AddressPubKeyHash, *btcutil.AddressScriptHash:
	case *btcutil.AddressWitnessPubKeyHash, *btcutil.AddressWitnessScriptHash, *btcutil.AddressTaproot:
		if chain == ChainDogecoin {
			return nil, "", fmt.Errorf("%w: dogecoin has no segwit", ErrBadAddress)
		}
	default:
		return nil, "", fmt.Errorf("%w: unsupported address type %T", ErrBadAddress, a)
	}
	if !a.IsForNet(params) {
		return nil, "", fmt.Errorf("%w: address is for another network", ErrBadAddress)
	}
	script, err = txscript.PayToAddrScript(a)
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", ErrBadAddress, err)
	}
	return script, a.EncodeAddress(), nil
}

// parseCashAddr decodes a P2PKH/P2SH CashAddr with or without the prefix.
func parseCashAddr(net Network, s string) ([]byte, string, error) {
	prefix := cashAddrMainPrefix
	if net == Testnet {
		prefix = cashAddrTestPrefix
	}
	if strings.ToLower(s) != s && strings.ToUpper(s) != s {
		return nil, "", fmt.Errorf("%w: mixed case", ErrBadAddress)
	}
	s = strings.ToLower(s)
	if p, rest, ok := strings.Cut(s, ":"); ok {
		if p != prefix {
			return nil, "", fmt.Errorf("%w: prefix %q, want %q", ErrBadAddress, p, prefix)
		}
		s = rest
	}

	values := make([]byte, 0, len(prefix)+1+len(s))
	for i := range len(prefix) {
		values = append(values, prefix[i]&0x1f)
	}
	values = append(values, 0)
	data := make([]byte, 0, len(s))
	for _, c := range s {
		i := strings.IndexRune(cashAddrCharset, c)
		if i < 0 {
			return nil, "", fmt.Errorf("%w: invalid character", ErrBadAddress)
		}
		data = append(data, byte(i))
	}
	if len(data) < 8 {
		return nil, "", fmt.Errorf("%w: too short", ErrBadAddress)
	}
	if cashAddrPolymod(append(values, data...)) != 0 {
		return nil, "", fmt.Errorf("%w: bad checksum", ErrBadAddress)
	}

	payload, ok := convertBitsStrict(data[:len(data)-8], 5, 8)
	if !ok || len(payload) != 21 {
		return nil, "", fmt.Errorf("%w: bad payload", ErrBadAddress)
	}
	hash := payload[1:]
	var script []byte
	switch payload[0] {
	case 0x00: // P2PKH, 160 bit
		script = p2pkh(hash)
	case 0x08: // P2SH, 160 bit
		script = append(append([]byte{txscript.OP_HASH160, txscript.OP_DATA_20}, hash...), txscript.OP_EQUAL)
	default:
		return nil, "", fmt.Errorf("%w: unsupported cashaddr version %#x", ErrBadAddress, payload[0])
	}
	return script, cashAddr(prefix, payload[0], hash), nil
}

// cashAddr encodes a CashAddr payload without the prefix.
func cashAddr(prefix string, version byte, hash []byte) string {
	payload := convertBits(append([]byte{version}, hash...), 8, 5)
	values := make([]byte, 0, len(prefix)+1+len(payload)+8)
	for i := range len(prefix) {
		values = append(values, prefix[i]&0x1f)
	}
	values = append(values, 0)
	values = append(values, payload...)
	values = append(values, make([]byte, 8)...)
	mod := cashAddrPolymod(values)

	out := make([]byte, 0, len(payload)+8)
	for _, v := range payload {
		out = append(out, cashAddrCharset[v])
	}
	for i := range 8 {
		out = append(out, cashAddrCharset[(mod>>(5*(7-uint(i))))&0x1f])
	}
	return string(out)
}

// convertBitsStrict regroups 5-bit groups into bytes; padding must be zero bits.
func convertBitsStrict(data []byte, from, to uint) ([]byte, bool) {
	var acc, bits uint
	maxv := uint(1)<<to - 1
	out := make([]byte, 0, len(data)*int(from)/int(to))
	for _, b := range data {
		acc = acc<<from | uint(b)
		bits += from
		for bits >= to {
			bits -= to
			out = append(out, byte(acc>>bits&maxv))
		}
	}
	if bits >= from || (acc<<(to-bits))&maxv != 0 {
		return nil, false
	}
	return out, true
}
