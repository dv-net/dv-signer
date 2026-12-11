package policy

import (
	"fmt"
	"strconv"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/storage"
	"github.com/dv-net/dv-signer/pkg/attest"
)

const (
	minMigratedSecret = 10 // dv-processing uses 80-bit secrets
	maxMigratedSecret = 64
)

// CheckMigration validates what MigrateTx would store and returns the
// normalized cold wallet addresses per request entry.
func (s *Service) CheckMigration(totpSecret []byte, cold []*signerv1.MigratedColdWallets) ([][]string, error) {
	if l := len(totpSecret); l != 0 && (l < minMigratedSecret || l > maxMigratedSecret) {
		return nil, fmt.Errorf("%w: totp_secret must be %d..%d bytes", ErrInvalidArgument, minMigratedSecret, maxMigratedSecret)
	}
	seen := map[signerv1.Chain]bool{}
	out := make([][]string, len(cold))
	for i, c := range cold {
		if seen[c.GetChain()] {
			return nil, fmt.Errorf("%w: duplicate cold wallets of %s", ErrInvalidArgument, c.GetChain())
		}
		seen[c.GetChain()] = true
		norm, err := s.normalizeColdList(c.GetChain(), c.GetAddresses())
		if err != nil {
			return nil, err
		}
		out[i] = norm
	}
	return out, nil
}

// MigrateTx stores a confirmed TOTP secret (when not empty) and attests the
// cold lists of a key created in the same transaction: version 1, active now.
// norm comes from CheckMigration.
func (s *Service) MigrateTx(tx *storage.Txn, keyID string, totpSecret []byte, cold []*signerv1.MigratedColdWallets, norm [][]string) ([]*signerv1.ColdWalletList, error) {
	now := s.opts.Now()
	if len(totpSecret) != 0 {
		sealed, err := s.vault.Seal(totpContext(keyID), totpSecret)
		if err != nil {
			return nil, err
		}
		if err := setJSON(tx, totpKey(keyID), totpRecord{Sealed: sealed, Confirmed: true, CreatedAt: now.UTC()}); err != nil {
			return nil, err
		}
	}
	lists := make([]*signerv1.ColdWalletList, 0, len(cold))
	for i, c := range cold {
		list, err := s.signColdList(keyID, c.Chain, 1, now.Unix(), norm[i])
		if err != nil {
			return nil, err
		}
		if err := tx.Set(coldKey(keyID, c.Chain), []byte(strconv.FormatUint(list.Version, 10))); err != nil {
			return nil, err
		}
		lists = append(lists, list)
	}
	return lists, nil
}

func (s *Service) signColdList(keyID string, chain signerv1.Chain, version uint64, activeFrom int64, norm []string) (*signerv1.ColdWalletList, error) {
	msg, err := attest.ColdWalletList{KeyID: keyID, Chain: uint32(chain), Version: version, ActiveFrom: activeFrom, Addresses: norm}.Message() //nolint:gosec // enum
	if err != nil {
		return nil, err
	}
	sig, err := s.vault.SignIdentity(msg)
	if err != nil {
		return nil, err
	}
	return &signerv1.ColdWalletList{KeyId: keyID, Chain: chain, Version: version, Addresses: norm, ActiveFrom: activeFrom, Signature: sig}, nil
}
