// Package importseal seals a mnemonic for SignerService.CreateKey (ImportKey) and
// SignerService.MigrateOwner: HPKE (RFC 9180) base mode, DHKEM(X25519, HKDF-SHA256),
// HKDF-SHA256, ChaCha20-Poly1305, info "dv-signer/import/v1" (CreateKey) or
// "dv-signer/migrate/v1" (MigrateOwner), with the AAD binding the blob to the
// import key and the owner. The format is fixed by the comment of
// GetImportKeyResponse in schema/signer/v1/signer.proto; the signer opens what
// Seal produces. Verify the import key signature (attest.ImportKey) before sealing.
package importseal

import (
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
)

// Domain is the HPKE info and the AAD prefix of CreateKey imports.
const Domain = "dv-signer/import/v1"

// MigrateDomain is the HPKE info and the AAD prefix of MigrateOwner: a blob sealed
// for one method never opens in the other.
const MigrateDomain = "dv-signer/migrate/v1"

// Info returns the HPKE info of CreateKey imports.
func Info() []byte { return []byte(Domain) }

// AAD returns the AAD of a CreateKey import:
//
//	"dv-signer/import/v1" || 0x00
//	|| u16be(len(import_key_id)) || import_key_id
//	|| u16be(len(owner_ref)) || owner_ref
func AAD(importKeyID, ownerRef string) []byte { return DomainAAD(Domain, importKeyID, ownerRef) }

// MigrateAAD returns the AAD of MigrateOwner: as AAD with MigrateDomain.
func MigrateAAD(importKeyID, ownerRef string) []byte {
	return DomainAAD(MigrateDomain, importKeyID, ownerRef)
}

// DomainAAD returns domain || 0x00 || u16be(len(import_key_id)) || import_key_id
// || u16be(len(owner_ref)) || owner_ref.
func DomainAAD(domain, importKeyID, ownerRef string) []byte {
	b := make([]byte, 0, len(domain)+1+4+len(importKeyID)+len(ownerRef))
	b = append(b, domain...)
	b = append(b, 0)
	b = binary.BigEndian.AppendUint16(b, uint16(len(importKeyID))) //nolint:gosec // checked by Seal, short on the signer
	b = append(b, importKeyID...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(ownerRef))) //nolint:gosec // checked by Seal, validated by the signer
	return append(b, ownerRef...)
}

// Seal seals payload (a serialized signer.v1.ImportPayload) to the X25519 import
// key publicKey and returns the encapsulated key and the ciphertext.
func Seal(publicKey []byte, importKeyID, ownerRef string, payload []byte) (encapsulatedKey, sealed []byte, err error) {
	return seal(Domain, publicKey, importKeyID, ownerRef, payload)
}

// SealMigration seals payload (a serialized signer.v1.MigrationPayload) for
// MigrateOwner, like Seal with MigrateDomain.
func SealMigration(publicKey []byte, importKeyID, ownerRef string, payload []byte) (encapsulatedKey, sealed []byte, err error) {
	return seal(MigrateDomain, publicKey, importKeyID, ownerRef, payload)
}

func seal(domain string, publicKey []byte, importKeyID, ownerRef string, payload []byte) (encapsulatedKey, sealed []byte, err error) {
	if len(importKeyID) > math.MaxUint16 || len(ownerRef) > math.MaxUint16 {
		return nil, nil, errors.New("importseal: id too long")
	}

	pub, err := ecdh.X25519().NewPublicKey(publicKey)
	if err != nil {
		return nil, nil, fmt.Errorf("importseal: import key: %w", err)
	}
	hpub, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		return nil, nil, fmt.Errorf("importseal: import key: %w", err)
	}

	enc, sender, err := hpke.NewSender(hpub, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(domain))
	if err != nil {
		return nil, nil, fmt.Errorf("importseal: %w", err)
	}

	sealed, err = sender.Seal(DomainAAD(domain, importKeyID, ownerRef), payload)
	if err != nil {
		return nil, nil, fmt.Errorf("importseal: %w", err)
	}

	return enc, sealed, nil
}
