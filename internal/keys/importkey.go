package keys

import (
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/dv-net/dv-signer/pkg/importseal"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/audit"
	"github.com/dv-net/dv-signer/internal/derive"
	"github.com/dv-net/dv-signer/internal/storage"
	"github.com/dv-net/dv-signer/pkg/attest"
)

// HPKE suite of the import (fixed, see GetImportKeyResponse in signer.proto):
// mode base, DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305.

type importKeyRecord struct {
	PublicKey []byte `json:"public_key"`
	Sealed    []byte `json:"sealed"` // X25519 private key, vault.Seal("importkey\0<id>")
	ExpiresAt int64  `json:"expires_at"`
	Signature []byte `json:"signature"`
}

func importKeyContext(id string) []byte { return append([]byte("importkey\x00"), id...) }

// ImportAAD is the AAD the client uses when sealing an ImportPayload (importseal.AAD).
func ImportAAD(importKeyID, ownerRef string) []byte { return importseal.AAD(importKeyID, ownerRef) }

// GetImportKey returns the current import key, issuing a new one when less
// than half of its TTL is left, and drops expired keys. Requires an unlocked vault.
func (s *Service) GetImportKey(ctx context.Context) (*signerv1.GetImportKeyResponse, error) {
	identity, err := s.vault.IdentityPublic()
	if err != nil {
		return nil, err
	}
	now := s.opts.Now()

	var (
		id  string
		rec importKeyRecord
	)
	err = s.db.Update(func(tx *storage.Txn) error {
		var expired []string
		if err := tx.Scan(storage.PrefixImportKey, func(k string, v []byte) error {
			var r importKeyRecord
			if err := json.Unmarshal(v, &r); err != nil {
				return err
			}
			exp := time.Unix(r.ExpiresAt, 0)
			switch {
			case !now.Before(exp):
				expired = append(expired, k)
			case exp.Sub(now) > s.opts.ImportKeyTTL/2 && r.ExpiresAt > rec.ExpiresAt:
				id, rec = k[len(storage.PrefixImportKey):], r
			}
			return nil
		}); err != nil {
			return err
		}
		for _, k := range expired {
			if err := tx.Delete(k); err != nil {
				return err
			}
		}
		if id != "" {
			return nil
		}

		// Issue a new key. Cheap (X25519 keygen, one seal, one signature), fine under the lock.
		var err error
		if id, err = newID(); err != nil {
			return err
		}
		priv, err := ecdh.X25519().GenerateKey(nil)
		if err != nil {
			return err
		}
		scalar := priv.Bytes()
		defer clear(scalar)

		rec = importKeyRecord{PublicKey: priv.PublicKey().Bytes(), ExpiresAt: now.Add(s.opts.ImportKeyTTL).Unix()}
		if rec.Sealed, err = s.vault.Seal(importKeyContext(id), scalar); err != nil {
			return err
		}
		var pk [32]byte
		copy(pk[:], rec.PublicKey)
		msg, err := attest.ImportKey{ID: id, PublicKey: pk, ExpiresAt: rec.ExpiresAt}.Message()
		if err != nil {
			return err
		}
		if rec.Signature, err = s.vault.SignIdentity(msg); err != nil {
			return err
		}
		raw, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		return tx.Set(storage.PrefixImportKey+id, raw)
	})
	if err != nil {
		return nil, err
	}

	audit.Set(ctx, "import_key_id", id)
	return &signerv1.GetImportKeyResponse{
		ImportKeyId:         id,
		PublicKey:           rec.PublicKey,
		Signature:           rec.Signature,
		IdentityFingerprint: attest.Fingerprint(identity),
		ExpiresAt:           timestamppb.New(time.Unix(rec.ExpiresAt, 0)),
	}, nil
}

// openImport decrypts an ImportKey for ownerRef and returns the normalized
// mnemonic and passphrase. Every failure is ErrImportFailed (except an unknown
// or expired import key); the cause goes to the log.
func (s *Service) openImport(ctx context.Context, ik *signerv1.ImportKey, ownerRef string) (mnemonic, passphrase []byte, wipe func(), err error) {
	fail := func(reason string) ([]byte, []byte, func(), error) {
		s.rejectImport(ctx, reason, ownerRef)
		return nil, nil, nil, ErrImportFailed
	}
	pt, err := s.openSealed(ctx, importseal.Domain, ik.ImportKeyId, ik.EncapsulatedKey, ik.SealedBlob, ownerRef)
	if err != nil {
		return nil, nil, nil, err
	}
	defer clear(pt)

	var payload signerv1.ImportPayload
	if err := proto.Unmarshal(pt, &payload); err != nil {
		return fail("bad payload")
	}
	defer clear(payload.Mnemonic)

	norm := derive.NormalizeMnemonic(payload.Mnemonic)
	if err := derive.ValidateMnemonic(norm); err != nil {
		clear(norm)
		clear(payload.Passphrase)
		return fail("invalid mnemonic")
	}
	pass := payload.Passphrase
	return norm, pass, func() { clear(norm); clear(pass) }, nil
}

// OpenMigration decrypts the MigrationPayload of SignerService.MigrateOwner for
// ownerRef. The mnemonic is returned as sealed (no normalization); the caller
// zeroes the payload. Failures are ErrImportFailed (the cause goes to the log)
// or ErrImportKeyExpired.
func (s *Service) OpenMigration(ctx context.Context, importKeyID string, encapsulatedKey, sealedBlob []byte, ownerRef string) (*signerv1.MigrationPayload, error) {
	pt, err := s.openSealed(ctx, importseal.MigrateDomain, importKeyID, encapsulatedKey, sealedBlob, ownerRef)
	if err != nil {
		return nil, err
	}
	defer clear(pt)
	payload := new(signerv1.MigrationPayload)
	if err := proto.Unmarshal(pt, payload); err != nil || len(payload.Mnemonic) == 0 {
		WipeMigration(payload)
		s.rejectImport(ctx, "bad payload", ownerRef)
		return nil, ErrImportFailed
	}
	return payload, nil
}

// WipeMigration zeroes the secrets of a payload.
func WipeMigration(p *signerv1.MigrationPayload) {
	if p != nil {
		clear(p.Mnemonic)
		clear(p.Passphrase)
		clear(p.TotpSecret)
	}
}

func (s *Service) rejectImport(ctx context.Context, reason, ownerRef string) {
	// The reason is for the operator (log, audit); the caller only gets ErrImportFailed.
	audit.Set(ctx, "import_rejected", reason)
	s.log.Warnw("import rejected", "reason", reason, "owner_ref", ownerRef)
}

// openSealed opens an HPKE blob sealed to the import key importKeyID for
// ownerRef in domain (importseal.Domain or importseal.MigrateDomain). The
// caller zeroes the plaintext.
func (s *Service) openSealed(ctx context.Context, domain, importKeyID string, encapsulatedKey, sealedBlob []byte, ownerRef string) ([]byte, error) {
	audit.Set(ctx, "import_key_id", importKeyID)
	fail := func(reason string) ([]byte, error) {
		s.rejectImport(ctx, reason, ownerRef)
		return nil, ErrImportFailed
	}

	raw, err := s.db.Get(storage.PrefixImportKey + importKeyID)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, ErrImportKeyExpired
	}
	if err != nil {
		return nil, err
	}
	var rec importKeyRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, fmt.Errorf("decode import key: %w", err)
	}
	if !s.opts.Now().Before(time.Unix(rec.ExpiresAt, 0)) {
		return nil, ErrImportKeyExpired
	}

	scalar, err := s.vault.Open(importKeyContext(importKeyID), rec.Sealed)
	if err != nil {
		return nil, err
	}
	defer clear(scalar)
	priv, err := ecdh.X25519().NewPrivateKey(scalar)
	if err != nil {
		return nil, fmt.Errorf("import private key: %w", err)
	}
	hk, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		return nil, err
	}

	r, err := hpke.NewRecipient(encapsulatedKey, hk, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte(domain))
	if err != nil {
		return fail("bad encapsulated key")
	}
	pt, err := r.Open(importseal.DomainAAD(domain, importKeyID, ownerRef), sealedBlob)
	if err != nil {
		return fail("blob does not open (wrong key, owner_ref, method or tampered)")
	}
	return pt, nil
}
