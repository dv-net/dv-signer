// Package migrate moves owners of dv-processing into the signer: parsing of
// the export file (used by the CLI) and the import itself (Service).
package migrate

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/audit"
	"github.com/dv-net/dv-signer/internal/keys"
	"github.com/dv-net/dv-signer/internal/policy"
	"github.com/dv-net/dv-signer/internal/storage"
)

// record is the result of an import: public data only. It is kept so that a
// repeated import returns the same cold lists instead of signing new ones.
type record struct {
	KeyID             string                     `json:"key_id"`
	MasterFingerprint string                     `json:"master_fingerprint"`
	ColdLists         []*signerv1.ColdWalletList `json:"cold_lists"`
}

func (r *record) migrateResponse(already bool) *signerv1.MigrateOwnerResponse {
	return &signerv1.MigrateOwnerResponse{
		KeyId: r.KeyID, MasterFingerprint: r.MasterFingerprint, ColdLists: r.ColdLists, AlreadyImported: already,
	}
}

func (r *record) response(already bool) *signerv1.ImportOwnerResponse {
	return &signerv1.ImportOwnerResponse{
		KeyId: r.KeyID, MasterFingerprint: r.MasterFingerprint, ColdLists: r.ColdLists, AlreadyImported: already,
	}
}

var errImported = errors.New("owner was imported concurrently")

// Service imports owners.
type Service struct {
	db     *storage.DB
	keys   *keys.Service
	policy *policy.Service
}

func New(db *storage.DB, k *keys.Service, p *policy.Service) *Service {
	return &Service{db: db, keys: k, policy: p}
}

// MigrateOwner is ImportOwner for processing (SignerService.MigrateOwner): the
// secrets come sealed to the import key, nothing is verify-only.
func (s *Service) MigrateOwner(ctx context.Context, req *signerv1.MigrateOwnerRequest) (*signerv1.MigrateOwnerResponse, error) {
	if l := len(req.OwnerRef); l == 0 || l > maxOwnerRefLen {
		return nil, fmt.Errorf("%w: owner_ref must be 1..%d bytes", keys.ErrInvalidArgument, maxOwnerRefLen)
	}
	payload, err := s.keys.OpenMigration(ctx, req.ImportKeyId, req.EncapsulatedKey, req.SealedBlob, req.OwnerRef)
	if err != nil {
		return nil, err
	}
	defer keys.WipeMigration(payload)

	rec, already, err := s.importOwner(ctx, &signerv1.ImportOwnerRequest{
		OwnerRef:    req.OwnerRef,
		Mnemonic:    payload.Mnemonic,
		Passphrase:  payload.Passphrase,
		TotpSecret:  payload.TotpSecret,
		Wallets:     req.Wallets,
		ColdWallets: req.ColdWallets,
	})
	if err != nil {
		return nil, err
	}
	return rec.migrateResponse(already), nil
}

// ImportOwner verifies and (unless verify_only) stores one owner.
func (s *Service) ImportOwner(ctx context.Context, req *signerv1.ImportOwnerRequest) (*signerv1.ImportOwnerResponse, error) {
	rec, already, err := s.importOwner(ctx, req)
	if err != nil || rec == nil {
		return nil, err
	}
	return rec.response(already), nil
}

// importOwner returns the record of the owner and whether it was imported before.
// With verify_only it returns an empty record of the verified fingerprint.
func (s *Service) importOwner(ctx context.Context, req *signerv1.ImportOwnerRequest) (*record, bool, error) {
	m := &keys.Migration{OwnerRef: req.OwnerRef, Mnemonic: req.Mnemonic, Passphrase: req.Passphrase, Wallets: req.Wallets}
	audit.Set(ctx, "verify_only", strconv.FormatBool(req.VerifyOnly), "wallets", strconv.Itoa(len(req.Wallets)))

	fp, err := s.keys.MigrationFingerprint(m)
	if err != nil {
		return nil, false, err
	}
	if rec, err := s.imported(ctx, req.OwnerRef, fp); rec != nil || err != nil {
		return rec, true, err
	}
	norm, err := s.policy.CheckMigration(req.TotpSecret, req.ColdWallets)
	if err != nil {
		return nil, false, err
	}
	if req.VerifyOnly {
		if err := s.keys.VerifyMigration(m); err != nil {
			return nil, false, err
		}
		audit.Set(ctx, "result", "verified", "master_fingerprint", fp)
		return &record{MasterFingerprint: fp}, false, nil
	}

	var rec record
	err = s.keys.Migrate(ctx, m, func(tx *storage.Txn, keyID, fingerprint string) error {
		if _, err := tx.Get(migratedKey(req.OwnerRef)); err == nil {
			return errImported
		} else if !errors.Is(err, storage.ErrNotFound) {
			return err
		}
		lists, err := s.policy.MigrateTx(tx, keyID, req.TotpSecret, req.ColdWallets, norm)
		if err != nil {
			return err
		}
		rec = record{KeyID: keyID, MasterFingerprint: fingerprint, ColdLists: lists}
		raw, err := json.Marshal(&rec)
		if err != nil {
			return err
		}
		return tx.Set(migratedKey(req.OwnerRef), raw)
	})
	if errors.Is(err, errImported) {
		r, err := s.imported(ctx, req.OwnerRef, fp)
		if err == nil && r == nil {
			err = errImported
		}
		return r, true, err
	}
	if err != nil {
		return nil, false, err
	}
	audit.Set(ctx, "totp_migrated", strconv.FormatBool(len(req.TotpSecret) != 0))
	for _, l := range rec.ColdLists {
		audit.Set(ctx, "cold_"+l.Chain.String(), fmt.Sprint(l.Addresses))
	}
	return &rec, false, nil
}

func (s *Service) imported(ctx context.Context, ownerRef, fingerprint string) (*record, error) {
	raw, err := s.db.Get(migratedKey(ownerRef))
	if errors.Is(err, storage.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r record
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("decode migration record: %w", err)
	}
	if r.MasterFingerprint != fingerprint {
		return nil, fmt.Errorf("%w: owner %s is already imported with another mnemonic", keys.ErrAlreadyExists, ownerRef)
	}
	audit.Set(ctx, "result", "idempotent_repeat", "created_key_id", r.KeyID)
	return &r, nil
}

// keys.maxOwnerRefLen; checked before the blob is opened.
const maxOwnerRefLen = 256

func migratedKey(ownerRef string) string { return storage.PrefixMigrated + ownerRef }
