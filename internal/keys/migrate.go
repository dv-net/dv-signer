package keys

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/audit"
	"github.com/dv-net/dv-signer/internal/derive"
	"github.com/dv-net/dv-signer/internal/storage"
	"github.com/dv-net/dv-signer/internal/vault"
)

// Migration is an existing mnemonic moved into the signer by the operator.
// Unlike CreateKey imports, the mnemonic is kept byte for byte and errors are
// explicit. The caller owns and zeroes the secrets.
type Migration struct {
	OwnerRef   string
	Mnemonic   []byte
	Passphrase []byte
	Wallets    []*signerv1.MigratedWallet
}

func (m *Migration) bindings() []*signerv1.ProcessingWalletBinding {
	var out []*signerv1.ProcessingWalletBinding
	for _, w := range m.Wallets {
		if w.GetProcessing() {
			out = append(out, &signerv1.ProcessingWalletBinding{Chain: w.Chain, EvmChainId: w.EvmChainId, Sequence: w.Sequence})
		}
	}
	return out
}

func (m *Migration) seed() ([]byte, error) {
	seed, err := derive.Seed(m.Mnemonic, m.Passphrase)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidArgument, err) // static texts, never words
	}
	return seed, nil
}

// MigrationFingerprint returns the master fingerprint of m.
func (s *Service) MigrationFingerprint(m *Migration) (string, error) {
	seed, err := m.seed()
	if err != nil {
		return "", err
	}
	defer clear(seed)
	return derive.MasterFingerprint(seed)
}

// VerifyMigration re-derives every wallet address and checks that the mnemonic
// is not stored yet. Writes nothing. Requires an unlocked vault.
func (s *Service) VerifyMigration(m *Migration) error {
	if l := len(m.OwnerRef); l == 0 || l > maxOwnerRefLen {
		return fmt.Errorf("%w: owner_ref must be 1..%d bytes", ErrInvalidArgument, maxOwnerRefLen)
	}
	if len(m.Wallets) > maxDerivations {
		return fmt.Errorf("%w: at most %d wallets per request", ErrInvalidArgument, maxDerivations)
	}
	seed, err := m.seed()
	if err != nil {
		return err
	}
	defer clear(seed)

	dedup, err := s.vault.KeyedHash("fp", seed)
	if err != nil {
		return err
	}
	if id, err := s.db.Get(storage.PrefixFingerIdx + hex.EncodeToString(dedup)); err == nil {
		return fmt.Errorf("%w: the mnemonic is already stored as key %s", ErrAlreadyExists, id)
	} else if !errors.Is(err, storage.ErrNotFound) {
		return err
	}

	seen := map[string]bool{}
	for _, b := range m.bindings() {
		k := bindingKey("", b.Chain, b.EvmChainId)
		if seen[k] {
			return fmt.Errorf("%w: several processing wallets for %s (evm_chain_id %d)", ErrInvalidArgument, b.Chain, b.EvmChainId)
		}
		seen[k] = true
	}
	return s.verifyAddresses(seed, m.Wallets)
}

func (s *Service) verifyAddresses(seed []byte, wallets []*signerv1.MigratedWallet) error {
	type account struct {
		path derive.Path
		acc  derive.AccountPublicKey
	}
	accounts := map[signerv1.Chain][]account{}
	for _, w := range wallets {
		if err := s.opts.Networks.validateBinding(&signerv1.ProcessingWalletBinding{
			Chain: w.GetChain(), EvmChainId: w.GetEvmChainId(), Sequence: w.GetSequence(),
		}); err != nil {
			return fmt.Errorf("wallet %s: %w", w.GetAddress(), err)
		}
		if _, ok := accounts[w.Chain]; ok {
			continue
		}
		for _, b := range s.opts.Networks.accountBranches() {
			if b.chain != w.Chain {
				continue
			}
			p, err := s.opts.Networks.path(b.chain, b.at)
			if err != nil {
				return err
			}
			acc, err := derive.Account(seed, p)
			if err != nil {
				return err
			}
			accounts[w.Chain] = append(accounts[w.Chain], account{p, acc})
		}
	}

	for _, w := range wallets {
		if w.Chain == signerv1.Chain_CHAIN_TON {
			// Fully hardened path: no account key, derive from the seed.
			p, err := s.opts.Networks.path(w.Chain, signerv1.AddressType_ADDRESS_TYPE_UNSPECIFIED)
			if err != nil {
				return err
			}
			k, err := derive.DeriveKey(seed, p, w.Sequence)
			if err != nil {
				return err
			}
			k.Zero()
			if k.Address != w.Address {
				return fmt.Errorf("%w: address mismatch: %s sequence %d is not %s", ErrInvalidArgument, w.Chain, w.Sequence, w.Address)
			}
			continue
		}
		match := false
		// dv-processing does not store the address type: any type of the chain may match.
		for _, a := range accounts[w.Chain] {
			got, _, err := derive.AddressFromAccount(a.acc, a.path, w.Sequence)
			if err != nil {
				return err
			}
			if got == w.Address || w.Chain == signerv1.Chain_CHAIN_EVM && strings.EqualFold(got, w.Address) {
				match = true
				break
			}
		}
		if !match {
			return fmt.Errorf("%w: address mismatch: %s sequence %d is not %s", ErrInvalidArgument, w.Chain, w.Sequence, w.Address)
		}
	}
	return nil
}

// Migrate verifies m and stores it as a new key. before runs first in the
// same transaction (the caller's own writes); its error cancels everything.
func (s *Service) Migrate(ctx context.Context, m *Migration, before func(tx *storage.Txn, keyID, fingerprint string) error) error {
	if err := s.VerifyMigration(m); err != nil {
		return err
	}
	keyID, err := newID()
	if err != nil {
		return err
	}
	rec, fp, err := s.buildRecord(ctx, keyID, signerv1.KeyOrigin_KEY_ORIGIN_MIGRATED, m.OwnerRef, m.Mnemonic, m.Passphrase)
	if err != nil {
		return err
	}
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	fpKey := storage.PrefixFingerIdx + hex.EncodeToString(fp)
	bindings := m.bindings()

	err = s.db.Update(func(tx *storage.Txn) error {
		if err := before(tx, keyID, rec.MasterFingerprint); err != nil {
			return err
		}
		if id, err := tx.Get(fpKey); err == nil {
			return fmt.Errorf("%w: the mnemonic is already stored as key %s", ErrAlreadyExists, id)
		} else if !errors.Is(err, storage.ErrNotFound) {
			return err
		}
		if err := vault.CheckCurrent(tx, rec.Sealed); err != nil {
			return err
		}
		if err := tx.Set(keyKey(keyID), raw); err != nil {
			return err
		}
		if err := tx.Set(fpKey, []byte(keyID)); err != nil {
			return err
		}
		for _, b := range bindings {
			if err := tx.Set(bindingKey(keyID, b.Chain, b.EvmChainId), []byte(strconv.FormatUint(uint64(b.Sequence), 10))); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return err
	}
	audit.Set(ctx, "result", "created", "created_key_id", keyID, "origin", rec.Origin.String(),
		"master_fingerprint", rec.MasterFingerprint, "processing_wallets", strconv.Itoa(len(bindings)))
	return nil
}
