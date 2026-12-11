// Package attest builds the canonical byte strings the signer identity key signs
// (Ed25519) and verifies such signatures. Formats are fixed by the comments of
// AccountPublicKey and ColdWalletList in schema/signer/v1/common.proto and must
// never change for a given version prefix: processing verifies them.
//
// Explicit encoding instead of deterministic protobuf: protobuf bytes are not
// guaranteed to be stable across library versions.
package attest

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
)

const (
	accountPublicKeyDomain = "dv-signer/account-public-key/v1"
	coldWalletListDomain   = "dv-signer/cold-list/v1"
	importKeyDomain        = "dv-signer/import-key/v1"
)

var ErrBadSignature = errors.New("attest: invalid signature")

// AccountPublicKey is the signed content of signer.v1.AccountPublicKey.
// Chain and AddressType are the proto enum numbers.
type AccountPublicKey struct {
	KeyID       string
	Chain       uint32
	AddressType uint32
	Path        string
	PublicKey   [33]byte
	ChainCode   [32]byte
}

// Message returns:
//
//	"dv-signer/account-public-key/v1" || 0x00
//	|| u16be(len(key_id)) || key_id
//	|| u32be(chain) || u32be(address_type)
//	|| u16be(len(path)) || path
//	|| public_key (33) || chain_code (32)
func (a AccountPublicKey) Message() ([]byte, error) {
	b := make([]byte, 0, len(accountPublicKeyDomain)+1+2+len(a.KeyID)+8+2+len(a.Path)+65)
	b = append(b, accountPublicKeyDomain...)
	b = append(b, 0)
	var err error
	if b, err = appendStr16(b, a.KeyID); err != nil {
		return nil, fmt.Errorf("key_id: %w", err)
	}
	b = binary.BigEndian.AppendUint32(b, a.Chain)
	b = binary.BigEndian.AppendUint32(b, a.AddressType)
	if b, err = appendStr16(b, a.Path); err != nil {
		return nil, fmt.Errorf("path: %w", err)
	}
	b = append(b, a.PublicKey[:]...)
	b = append(b, a.ChainCode[:]...)
	return b, nil
}

// ColdWalletList is the signed content of signer.v1.ColdWalletList.
// Addresses must already be normalized, sorted and unique (the signer does it
// before signing; Message rejects unsorted or duplicate input).
type ColdWalletList struct {
	KeyID      string
	Chain      uint32
	Version    uint64
	ActiveFrom int64 // unix seconds
	Addresses  []string
}

// Message returns:
//
//	"dv-signer/cold-list/v1" || 0x00
//	|| u16be(len(key_id)) || key_id
//	|| u32be(chain) || u64be(version) || i64be(active_from)
//	|| u32be(len(addresses))
//	|| for each address: u16be(len(address)) || address
func (c ColdWalletList) Message() ([]byte, error) {
	if len(c.Addresses) > math.MaxUint32 {
		return nil, errors.New("too many addresses")
	}
	for i := 1; i < len(c.Addresses); i++ {
		if c.Addresses[i-1] >= c.Addresses[i] {
			return nil, errors.New("addresses must be sorted and unique")
		}
	}

	b := make([]byte, 0, 64+len(c.KeyID)+len(c.Addresses)*48)
	b = append(b, coldWalletListDomain...)
	b = append(b, 0)
	var err error
	if b, err = appendStr16(b, c.KeyID); err != nil {
		return nil, fmt.Errorf("key_id: %w", err)
	}
	b = binary.BigEndian.AppendUint32(b, c.Chain)
	b = binary.BigEndian.AppendUint64(b, c.Version)
	b = binary.BigEndian.AppendUint64(b, uint64(c.ActiveFrom)) //nolint:gosec // two's complement by spec
	b = binary.BigEndian.AppendUint32(b, uint32(len(c.Addresses)))
	for i, a := range c.Addresses {
		if b, err = appendStr16(b, a); err != nil {
			return nil, fmt.Errorf("address %d: %w", i, err)
		}
	}
	return b, nil
}

// ImportKey is the signed content of signer.v1.GetImportKeyResponse.
type ImportKey struct {
	ID        string
	PublicKey [32]byte // X25519
	ExpiresAt int64    // unix seconds
}

// Message returns:
//
//	"dv-signer/import-key/v1" || 0x00
//	|| u16be(len(import_key_id)) || import_key_id
//	|| public_key (32) || i64be(expires_at)
func (k ImportKey) Message() ([]byte, error) {
	b := make([]byte, 0, len(importKeyDomain)+1+2+len(k.ID)+32+8)
	b = append(b, importKeyDomain...)
	b = append(b, 0)
	var err error
	if b, err = appendStr16(b, k.ID); err != nil {
		return nil, fmt.Errorf("import_key_id: %w", err)
	}
	b = append(b, k.PublicKey[:]...)
	return binary.BigEndian.AppendUint64(b, uint64(k.ExpiresAt)), nil //nolint:gosec // two's complement by spec
}

// Verify checks an Ed25519 identity signature over msg.
func Verify(identity ed25519.PublicKey, msg, sig []byte) error {
	if len(identity) != ed25519.PublicKeySize || !ed25519.Verify(identity, msg, sig) {
		return ErrBadSignature
	}
	return nil
}

// Fingerprint is the identity key fingerprint pinned by clients: hex(sha256(public key)).
func Fingerprint(identity ed25519.PublicKey) string {
	sum := sha256.Sum256(identity)
	return hex.EncodeToString(sum[:])
}

func appendStr16(b []byte, s string) ([]byte, error) {
	if len(s) > math.MaxUint16 {
		return nil, errors.New("longer than 65535 bytes")
	}
	b = binary.BigEndian.AppendUint16(b, uint16(len(s)))
	return append(b, s...), nil
}
