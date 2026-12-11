// Package derive derives keys and addresses from a BIP39 seed exactly like
// dv-processing pkg/walletsdk does, so addresses already issued stay valid.
// Parity is checked by golden vectors generated from walletsdk
// (testdata/golden.json, see TestGolden).
//
// Paths are fixed here; callers pass only (chain, address type, network, sequence).
//
// Note: hdkeychain and btcec keep key material in Go heap objects that can not be
// wiped. Callers zero what this package returns as []byte; intermediate keys
// become garbage right after the call.
package derive

import (
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/btcsuite/btcd/btcutil"
	"github.com/btcsuite/btcd/btcutil/hdkeychain"
	"github.com/btcsuite/btcd/chaincfg"
)

// Chain is a blockchain family. All EVM networks share keys and addresses.
type Chain uint8

const (
	ChainUnknown Chain = iota
	ChainBitcoin
	ChainLitecoin
	ChainBitcoinCash
	ChainDogecoin
	ChainEVM
	ChainTron
	ChainTON
)

func (c Chain) String() string {
	switch c {
	case ChainBitcoin:
		return "bitcoin"
	case ChainLitecoin:
		return "litecoin"
	case ChainBitcoinCash:
		return "bitcoincash"
	case ChainDogecoin:
		return "dogecoin"
	case ChainEVM:
		return "evm"
	case ChainTron:
		return "tron"
	case ChainTON:
		return "ton"
	default:
		return "unknown"
	}
}

// AddressType selects the BIP purpose for BTC and LTC. Other chains have a
// single address type and use AddressTypeNone.
type AddressType uint8

const (
	AddressTypeNone AddressType = iota
	AddressTypeP2PKH
	AddressTypeP2SHP2WPKH
	AddressTypeP2WPKH
	AddressTypeP2TR
)

// Network selects address encoding (and coin type where walletsdk depends on it).
type Network uint8

const (
	Mainnet Network = iota
	Testnet
)

// Path identifies a derivation branch: everything except the sequence.
type Path struct {
	Chain       Chain
	AddressType AddressType
	Network     Network
}

var (
	ErrUnsupportedPath  = errors.New("unsupported chain/address type combination")
	ErrSequenceRange    = errors.New("sequence must be below 2^31")
	ErrNoPublicDerivate = errors.New("chain has no public derivation (all path steps are hardened)")
	ErrSeedLength       = errors.New("seed must be 64 bytes")
)

const hardened = hdkeychain.HardenedKeyStart

// branch returns purpose and coin type of the path, as walletsdk hardcodes them.
func (p Path) branch() (purpose, coin uint32, err error) {
	switch p.Chain {
	case ChainBitcoin, ChainLitecoin:
		switch p.AddressType {
		case AddressTypeP2PKH:
			purpose = 44
		case AddressTypeP2SHP2WPKH:
			purpose = 49
		case AddressTypeP2WPKH:
			purpose = 84
		case AddressTypeP2TR:
			purpose = 86
		default:
			return 0, 0, ErrUnsupportedPath
		}
		// walletsdk uses coin 0 / 2 on testnet too.
		if p.Chain == ChainBitcoin {
			return purpose, 0, nil
		}
		return purpose, 2, nil
	case ChainBitcoinCash, ChainDogecoin, ChainEVM, ChainTron, ChainTON:
		if p.AddressType != AddressTypeNone {
			return 0, 0, ErrUnsupportedPath
		}
	default:
		return 0, 0, ErrUnsupportedPath
	}

	switch p.Chain {
	case ChainBitcoinCash:
		// walletsdk takes HDCoinType from bchd chain params: 145 mainnet, 1 testnet.
		if p.Network == Testnet {
			return 44, 1, nil
		}
		return 44, 145, nil
	case ChainDogecoin:
		return 44, 3, nil // also on testnet
	case ChainEVM:
		return 44, 60, nil
	case ChainTron:
		return 44, 195, nil
	default: // TON
		return 44, 607, nil
	}
}

// AccountPath returns the path of the node exported as AccountPublicKey,
// e.g. "m/84'/0'/0'/0".
func (p Path) AccountPath() (string, error) {
	if p.Chain == ChainTON {
		return "", ErrNoPublicDerivate
	}
	purpose, coin, err := p.branch()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("m/%d'/%d'/0'/0", purpose, coin), nil
}

// Key is a derived key pair. Zero it when done.
type Key struct {
	// secp256k1: 32-byte scalar. TON: 32-byte ed25519 seed.
	Private []byte
	// secp256k1: 33-byte compressed. TON: 32-byte ed25519.
	Public  []byte
	Address string
}

// Zero wipes the private key bytes.
func (k *Key) Zero() {
	if k != nil {
		clear(k.Private)
	}
}

// MasterFingerprint is the BIP32 master key fingerprint (hex of the first 4
// bytes of hash160 of the master public key), as wallets show it.
func MasterFingerprint(seed []byte) (string, error) {
	if len(seed) != 64 {
		return "", ErrSeedLength
	}
	master, err := hdkeychain.NewMaster(seed, &chaincfg.MainNetParams)
	if err != nil {
		return "", fmt.Errorf("master key: %w", err)
	}
	pub, err := master.ECPubKey()
	if err != nil {
		return "", fmt.Errorf("master public key: %w", err)
	}
	return hex.EncodeToString(btcutil.Hash160(pub.SerializeCompressed())[:4]), nil
}

// AccountPublicKey is the public change-level node m/purpose'/coin'/0'/0.
// Addresses are derived from it as AccountPublicKey + sequence (non-hardened).
type AccountPublicKey struct {
	Path      string
	PublicKey [33]byte
	ChainCode [32]byte
}

// DeriveKey derives the key and address of (path, sequence) from a 64-byte BIP39 seed.
func DeriveKey(seed []byte, p Path, sequence uint32) (*Key, error) {
	if len(seed) != 64 {
		return nil, ErrSeedLength
	}
	if sequence >= hardened {
		return nil, ErrSequenceRange
	}
	if p.Chain == ChainTON {
		return deriveTON(seed, p.Network, sequence)
	}

	change, err := changeNode(seed, p)
	if err != nil {
		return nil, err
	}
	child, err := change.Derive(sequence)
	if err != nil {
		return nil, fmt.Errorf("derive child: %w", err)
	}

	priv, err := child.ECPrivKey()
	if err != nil {
		return nil, fmt.Errorf("child private key: %w", err)
	}
	pub := priv.PubKey().SerializeCompressed()

	addr, err := Address(p, pub)
	if err != nil {
		return nil, err
	}

	return &Key{Private: priv.Serialize(), Public: pub, Address: addr}, nil
}

// Account derives the AccountPublicKey of a path.
func Account(seed []byte, p Path) (AccountPublicKey, error) {
	var acc AccountPublicKey
	if len(seed) != 64 {
		return acc, ErrSeedLength
	}
	path, err := p.AccountPath()
	if err != nil {
		return acc, err
	}

	change, err := changeNode(seed, p)
	if err != nil {
		return acc, err
	}
	pub, err := change.ECPubKey()
	if err != nil {
		return acc, fmt.Errorf("change public key: %w", err)
	}

	acc.Path = path
	copy(acc.PublicKey[:], pub.SerializeCompressed())
	copy(acc.ChainCode[:], change.ChainCode())
	return acc, nil
}

// AddressFromAccount derives the address and compressed public key of
// sequence from an AccountPublicKey, without any private key.
func AddressFromAccount(acc AccountPublicKey, p Path, sequence uint32) (string, []byte, error) {
	if sequence >= hardened {
		return "", nil, ErrSequenceRange
	}
	want, err := p.AccountPath()
	if err != nil {
		return "", nil, err
	}
	if acc.Path != want {
		return "", nil, fmt.Errorf("account key path %q does not match %q", acc.Path, want)
	}

	params := &chaincfg.MainNetParams // version bytes only; never serialized
	node := hdkeychain.NewExtendedKey(params.HDPublicKeyID[:], acc.PublicKey[:], acc.ChainCode[:], []byte{0, 0, 0, 0}, 4, 0, false)
	child, err := node.Derive(sequence)
	if err != nil {
		return "", nil, fmt.Errorf("derive child: %w", err)
	}
	pk, err := child.ECPubKey()
	if err != nil {
		return "", nil, fmt.Errorf("child public key: %w", err)
	}
	pub := pk.SerializeCompressed()

	addr, err := Address(p, pub)
	if err != nil {
		return "", nil, err
	}
	return addr, pub, nil
}

// changeNode derives m/purpose'/coin'/0'/0 with private key.
func changeNode(seed []byte, p Path) (*hdkeychain.ExtendedKey, error) {
	purpose, coin, err := p.branch()
	if err != nil {
		return nil, err
	}

	// Params only set extended key version bytes, which are never serialized here.
	master, err := hdkeychain.NewMaster(seed, &chaincfg.MainNetParams)
	if err != nil {
		return nil, fmt.Errorf("master key: %w", err)
	}

	k := master
	for _, idx := range []uint32{hardened + purpose, hardened + coin, hardened + 0, 0} {
		if k, err = k.Derive(idx); err != nil {
			return nil, fmt.Errorf("derive %d: %w", idx, err)
		}
	}
	return k, nil
}
