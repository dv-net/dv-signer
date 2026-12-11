package derive

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcec/v2"
	"github.com/btcsuite/btcd/btcec/v2/schnorr"
	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/base58"
	"github.com/btcsuite/btcd/chaincfg"
	"github.com/btcsuite/btcd/txscript"
	"github.com/btcsuite/btcd/wire"
	"golang.org/x/crypto/sha3"
)

// Address version bytes, copied from the libraries walletsdk uses
// (btcd, ltcd, bchd chaincfg and dv-processing pkg/chainparams for Dogecoin).
var (
	btcMain = addrParams(0, 0x00, 0x05, "bc")
	btcTest = addrParams(0, 0x6f, 0xc4, "tb")
	ltcMain = addrParams(0xdbb6c0fb, 0x30, 0x32, "ltc")
	ltcTest = addrParams(0xf1c8d2fd, 0x6f, 0x3a, "tltc")
	dogMain = addrParams(0xc0c0c0c0, 0x1e, 0x16, "")
	dogTest = addrParams(0xdcb7c1fc, 0x71, 0xc4, "")
)

// btcutil.DecodeAddress recognizes bech32 only for networks registered in
// chaincfg (bitcoin's are registered by chaincfg itself). Litecoin and
// Dogecoin are registered here under their network magic.
func init() {
	for _, p := range []*chaincfg.Params{ltcMain, ltcTest, dogMain, dogTest} {
		if err := chaincfg.Register(p); err != nil {
			panic("derive: register chain params: " + err.Error())
		}
	}
}

const (
	cashAddrMainPrefix = "bitcoincash"
	cashAddrTestPrefix = "bchtest"
	tronAddressPrefix  = 0x41
)

func addrParams(magic wire.BitcoinNet, pkh, sh byte, hrp string) *chaincfg.Params {
	return &chaincfg.Params{Net: magic, PubKeyHashAddrID: pkh, ScriptHashAddrID: sh, Bech32HRPSegwit: hrp}
}

// Address encodes a compressed secp256k1 public key (33 bytes) as the address
// string walletsdk returns for this path. Not for TON.
func Address(p Path, compressedPub []byte) (string, error) {
	pub, err := btcec.ParsePubKey(compressedPub)
	if err != nil {
		return "", fmt.Errorf("parse public key: %w", err)
	}
	if len(compressedPub) != btcec.PubKeyBytesLenCompressed {
		return "", errors.New("public key must be compressed")
	}

	switch p.Chain {
	case ChainBitcoin, ChainLitecoin:
		params := btcMain
		switch {
		case p.Chain == ChainBitcoin && p.Network == Testnet:
			params = btcTest
		case p.Chain == ChainLitecoin && p.Network == Mainnet:
			params = ltcMain
		case p.Chain == ChainLitecoin && p.Network == Testnet:
			params = ltcTest
		}
		return segwitFamilyAddress(p.AddressType, pub, params)

	case ChainDogecoin:
		params := dogMain
		if p.Network == Testnet {
			params = dogTest
		}
		a, err := btcutil.NewAddressPubKeyHash(btcutil.Hash160(compressedPub), params)
		if err != nil {
			return "", err
		}
		return a.EncodeAddress(), nil

	case ChainBitcoinCash:
		prefix := cashAddrMainPrefix
		if p.Network == Testnet {
			prefix = cashAddrTestPrefix
		}
		// walletsdk returns bchutil AddressPubKeyHash.String(): cashaddr without the prefix.
		return cashAddrP2PKH(prefix, btcutil.Hash160(compressedPub)), nil

	case ChainEVM:
		// walletsdk lowercases the checksummed address.
		return "0x" + hex.EncodeToString(ethAddress(pub)), nil

	case ChainTron:
		return base58.CheckEncode(ethAddress(pub), tronAddressPrefix), nil

	default:
		return "", ErrUnsupportedPath
	}
}

func segwitFamilyAddress(t AddressType, pub *btcec.PublicKey, params *chaincfg.Params) (string, error) {
	hash := btcutil.Hash160(pub.SerializeCompressed())

	switch t {
	case AddressTypeP2PKH:
		a, err := btcutil.NewAddressPubKeyHash(hash, params)
		if err != nil {
			return "", err
		}
		return a.EncodeAddress(), nil
	case AddressTypeP2SHP2WPKH:
		// redeem script: OP_0 <20-byte key hash>
		redeem := append([]byte{0x00, 0x14}, hash...)
		a, err := btcutil.NewAddressScriptHash(redeem, params)
		if err != nil {
			return "", err
		}
		return a.EncodeAddress(), nil
	case AddressTypeP2WPKH:
		a, err := btcutil.NewAddressWitnessPubKeyHash(hash, params)
		if err != nil {
			return "", err
		}
		return a.EncodeAddress(), nil
	case AddressTypeP2TR:
		tapKey := txscript.ComputeTaprootKeyNoScript(pub)
		a, err := btcutil.NewAddressTaproot(schnorr.SerializePubKey(tapKey), params)
		if err != nil {
			return "", err
		}
		return a.EncodeAddress(), nil
	default:
		return "", ErrUnsupportedPath
	}
}

// ethAddress is keccak256(uncompressed pubkey without 0x04)[12:].
func ethAddress(pub *btcec.PublicKey) []byte {
	h := sha3.NewLegacyKeccak256()
	h.Write(pub.SerializeUncompressed()[1:])
	return h.Sum(nil)[12:]
}

const cashAddrCharset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

// cashAddrP2PKH encodes a P2PKH CashAddr (version byte 0: type 0, 160-bit hash)
// and returns it without the "prefix:" part.
func cashAddrP2PKH(prefix string, hash160 []byte) string { return cashAddr(prefix, 0x00, hash160) }

func cashAddrPolymod(values []byte) uint64 {
	c := uint64(1)
	for _, d := range values {
		c0 := c >> 35
		c = ((c & 0x07ffffffff) << 5) ^ uint64(d)
		if c0&0x01 != 0 {
			c ^= 0x98f2bc8e61
		}
		if c0&0x02 != 0 {
			c ^= 0x79b76d99e2
		}
		if c0&0x04 != 0 {
			c ^= 0xf33e5fb3c4
		}
		if c0&0x08 != 0 {
			c ^= 0xae2eabe2a8
		}
		if c0&0x10 != 0 {
			c ^= 0x1e4f43e470
		}
	}
	return c ^ 1
}

// convertBits regroups bits with padding (BIP173/CashAddr style).
func convertBits(data []byte, from, to uint) []byte {
	var acc, bits uint
	maxv := uint(1)<<to - 1
	out := make([]byte, 0, len(data)*int(from)/int(to)+1)
	for _, b := range data {
		acc = acc<<from | uint(b)
		bits += from
		for bits >= to {
			bits -= to
			out = append(out, byte(acc>>bits&maxv))
		}
	}
	if bits > 0 {
		out = append(out, byte(acc<<(to-bits)&maxv))
	}
	return out
}
