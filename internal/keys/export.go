package keys

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/audit"
	"github.com/dv-net/dv-signer/internal/storage"
)

// ErrExportTooSoon: the previous export was less than ExportInterval ago.
var ErrExportTooSoon = errors.New("mnemonic export is rate limited")

const (
	defaultPageSize = 100
	maxPageSize     = 1000
)

// ListKeys returns key metadata ordered by key id. Works while locked.
func (s *Service) ListKeys(pageSize uint32, pageToken string) ([]*signerv1.KeyInfo, string, error) {
	n := int(pageSize)
	if n == 0 {
		n = defaultPageSize
	}
	n = min(n, maxPageSize)

	var out []*signerv1.KeyInfo
	next := ""
	err := s.db.Scan(storage.PrefixKeys, func(k string, raw []byte) error {
		id := strings.TrimPrefix(k, storage.PrefixKeys)
		if id <= pageToken {
			return nil
		}
		if len(out) == n {
			next = out[n-1].KeyId
			return errStopScan
		}
		var r keyRecord
		if err := json.Unmarshal(raw, &r); err != nil {
			return fmt.Errorf("decode %s: %w", k, err)
		}
		info := &signerv1.KeyInfo{
			KeyId: id, Origin: r.Origin, MasterFingerprint: r.MasterFingerprint,
			CreatedAt: timestamppb.New(r.CreatedAt), OwnerRef: r.OwnerRef,
		}
		if r.ExportedAt != nil {
			info.ExportedAt = timestamppb.New(*r.ExportedAt)
		}
		out = append(out, info)
		return nil
	})
	if err != nil && !errors.Is(err, errStopScan) {
		return nil, "", err
	}
	return out, next, nil
}

var errStopScan = errors.New("stop scan")

// Export is a decrypted mnemonic. Call Wipe when done.
type Export struct {
	Mnemonic          []byte
	Passphrase        []byte
	MasterFingerprint string
}

func (e *Export) Wipe() {
	clear(e.Mnemonic)
	clear(e.Passphrase)
}

// ExportMnemonic returns the mnemonic of a key after the master password is
// entered again. At most one export per interval for the whole signer; a
// wrong password does not use it up. The export time is stored (globally and
// as the key's exported_at) before the mnemonic is returned.
func (s *Service) ExportMnemonic(ctx context.Context, keyID string, password []byte, interval time.Duration) (*Export, error) {
	r, err := s.loadKey(keyID)
	if err != nil {
		return nil, err
	}
	now := s.opts.Now().UTC()
	if err := s.exportAllowed(nil, now, interval); err != nil {
		return nil, err
	}
	if err := s.vault.VerifyPassword(password); err != nil {
		audit.Set(ctx, "result", "password_rejected")
		return nil, err
	}

	m, p, wipe, err := s.vault.OpenMnemonic(keyID, r.Sealed)
	if err != nil {
		return nil, err
	}
	defer wipe()
	e := &Export{Mnemonic: append([]byte(nil), m...), Passphrase: append([]byte(nil), p...), MasterFingerprint: r.MasterFingerprint}

	err = s.db.Update(func(tx *storage.Txn) error {
		if err := s.exportAllowed(tx, now, interval); err != nil {
			return err
		}
		raw, err := tx.Get(keyKey(keyID))
		if err != nil {
			return err
		}
		var cur keyRecord
		if err := json.Unmarshal(raw, &cur); err != nil {
			return err
		}
		cur.ExportedAt = &now
		if raw, err = json.Marshal(&cur); err != nil {
			return err
		}
		if err := tx.Set(keyKey(keyID), raw); err != nil {
			return err
		}
		return tx.Set(storage.KeyLastExport, []byte(now.Format(time.RFC3339Nano)))
	})
	if err != nil {
		e.Wipe()
		return nil, err
	}
	// Words of a mnemonic are never logged: only that it happened.
	audit.Set(ctx, "result", "exported", "master_fingerprint", r.MasterFingerprint, "origin", r.Origin.String(),
		"owner_ref", r.OwnerRef, "words", fmt.Sprint(len(bytes.Fields(e.Mnemonic))), "has_passphrase", fmt.Sprint(len(e.Passphrase) != 0))
	s.log.Warnw("mnemonic exported", "key_id", keyID, "owner_ref", r.OwnerRef)
	return e, nil
}

// exportAllowed reads the last export time (from tx when given).
func (s *Service) exportAllowed(tx *storage.Txn, now time.Time, interval time.Duration) error {
	var raw []byte
	var err error
	if tx != nil {
		raw, err = tx.Get(storage.KeyLastExport)
	} else {
		raw, err = s.db.Get(storage.KeyLastExport)
	}
	if errors.Is(err, storage.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	last, err := time.Parse(time.RFC3339Nano, string(raw))
	if err != nil {
		return fmt.Errorf("decode last export time: %w", err)
	}
	if next := last.Add(interval); now.Before(next) {
		return fmt.Errorf("%w: the next export is allowed at %s", ErrExportTooSoon, next.Format(time.RFC3339))
	}
	return nil
}
