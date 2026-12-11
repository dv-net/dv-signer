// Package keys creates and stores owner keys and serves their public data.
//
// A key record keys/<key_id> holds the mnemonic and BIP39 passphrase sealed by
// the vault, plus public data (master fingerprint, signed account public keys)
// that is served even while the vault is locked. Expensive work (PBKDF2, BIP32,
// signing) runs outside storage transactions; Update is used only to make the
// checks and writes of one CreateKey atomic.
package keys

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/dv-net/mx/logger"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/audit"
	"github.com/dv-net/dv-signer/internal/derive"
	"github.com/dv-net/dv-signer/internal/storage"
	"github.com/dv-net/dv-signer/internal/vault"
	"github.com/dv-net/dv-signer/pkg/attest"
)

var (
	ErrInvalidArgument = errors.New("invalid argument")
	ErrNotFound        = errors.New("key not found")
	ErrAlreadyExists   = errors.New("already exists")
	// ErrImportFailed is the only error of a failed import, whatever the cause
	// (bad blob, bad payload, bad mnemonic, mnemonic already in use): the
	// caller must not learn whether a mnemonic is known. The cause is logged
	// for the operator.
	ErrImportFailed = errors.New("import failed")
	// ErrImportKeyExpired: the client should fetch a new import key.
	ErrImportKeyExpired = errors.New("import key is unknown or expired")
)

const (
	recordVersion     = 1
	maxIdempotencyLen = 128
	maxOwnerRefLen    = 256
	maxDerivations    = 1000
	// DefaultImportKeyTTL is how long an import key is accepted. A new key is
	// issued when less than half of the TTL is left.
	DefaultImportKeyTTL = 24 * time.Hour
)

// Options configure the service.
type Options struct {
	Networks     Networks
	ImportKeyTTL time.Duration
	Now          func() time.Time
}

// Service is safe for concurrent use.
type Service struct {
	db    *storage.DB
	vault *vault.Vault
	log   logger.Logger
	opts  Options
}

func New(db *storage.DB, v *vault.Vault, log logger.Logger, opts Options) *Service {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.ImportKeyTTL <= 0 {
		opts.ImportKeyTTL = DefaultImportKeyTTL
	}
	return &Service{db: db, vault: v, log: log, opts: opts}
}

// ----- records -----

type accountKeyRecord struct {
	Chain       signerv1.Chain       `json:"chain"`
	AddressType signerv1.AddressType `json:"address_type"`
	Path        string               `json:"path"`
	PublicKey   []byte               `json:"public_key"`
	ChainCode   []byte               `json:"chain_code"`
	Signature   []byte               `json:"signature"`
}

type keyRecord struct {
	Version           int                `json:"version"`
	Origin            signerv1.KeyOrigin `json:"origin"`
	OwnerRef          string             `json:"owner_ref"`
	CreatedAt         time.Time          `json:"created_at"`
	ExportedAt        *time.Time         `json:"exported_at,omitempty"`
	MasterFingerprint string             `json:"master_fingerprint"`
	Sealed            []byte             `json:"sealed"` // vault.SealMnemonic
	AccountKeys       []accountKeyRecord `json:"account_keys"`
}

type idemRecord struct {
	KeyID    string `json:"key_id"`
	OwnerRef string `json:"owner_ref"`
	Source   string `json:"source"` // "generate" | "import"
}

func keyKey(id string) string { return storage.PrefixKeys + id }

func bindingKey(keyID string, c signerv1.Chain, evmChainID uint64) string {
	return storage.PrefixProcWal + keyID + "/" + strconv.Itoa(int(c)) + "/" + strconv.FormatUint(evmChainID, 10)
}

func newID() (string, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func (r *keyRecord) accountPublicKeys(keyID string) []*signerv1.AccountPublicKey {
	out := make([]*signerv1.AccountPublicKey, 0, len(r.AccountKeys))
	for _, a := range r.AccountKeys {
		out = append(out, &signerv1.AccountPublicKey{
			KeyId:       keyID,
			Chain:       a.Chain,
			AddressType: a.AddressType,
			Path:        a.Path,
			PublicKey:   a.PublicKey,
			ChainCode:   a.ChainCode,
			Signature:   a.Signature,
		})
	}
	return out
}

func (r *keyRecord) response(keyID string) *signerv1.CreateKeyResponse {
	return &signerv1.CreateKeyResponse{
		KeyId:             keyID,
		Origin:            r.Origin,
		MasterFingerprint: r.MasterFingerprint,
		AccountPublicKeys: r.accountPublicKeys(keyID),
	}
}

func (s *Service) loadKey(keyID string) (*keyRecord, error) {
	raw, err := s.db.Get(keyKey(keyID))
	if errors.Is(err, storage.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, err
	}
	var r keyRecord
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("decode key record: %w", err)
	}
	return &r, nil
}

// ----- CreateKey -----

// CreateKey creates a key from a generated or imported mnemonic. Requires an
// unlocked vault. Repeated calls with the same idempotency_key return the
// first result; reusing the key with other parameters is an error.
func (s *Service) CreateKey(ctx context.Context, req *signerv1.CreateKeyRequest) (*signerv1.CreateKeyResponse, error) {
	if err := s.validateCreate(req); err != nil {
		return nil, err
	}
	source := "generate"
	if req.GetImportKey() != nil {
		source = "import"
	}

	audit.Set(ctx, "source", source)
	if resp, err := s.idempotent(req.IdempotencyKey, req.OwnerRef, source); resp != nil || err != nil {
		if resp != nil {
			audit.Set(ctx, "result", "idempotent_repeat", "created_key_id", resp.KeyId)
		}
		return resp, err
	}

	var (
		mnemonic, passphrase []byte
		wipe                 func()
		origin               signerv1.KeyOrigin
		err                  error
	)
	switch src := req.Source.(type) {
	case *signerv1.CreateKeyRequest_Generate:
		origin = signerv1.KeyOrigin_KEY_ORIGIN_GENERATED
		mnemonic, err = generateMnemonic(src.Generate.WordCount)
		wipe = func() { clear(mnemonic) }
	case *signerv1.CreateKeyRequest_ImportKey:
		origin = signerv1.KeyOrigin_KEY_ORIGIN_IMPORTED
		mnemonic, passphrase, wipe, err = s.openImport(ctx, src.ImportKey, req.OwnerRef)
	default:
		return nil, fmt.Errorf("%w: source (generate or import_key) is required", ErrInvalidArgument)
	}
	if err != nil {
		return nil, err
	}
	defer wipe()

	keyID, err := newID()
	if err != nil {
		return nil, err
	}
	rec, fp, err := s.buildRecord(ctx, keyID, origin, req.OwnerRef, mnemonic, passphrase)
	if err != nil {
		return nil, err
	}

	raw, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	idem, err := json.Marshal(idemRecord{KeyID: keyID, OwnerRef: req.OwnerRef, Source: source})
	if err != nil {
		return nil, err
	}
	fpKey := storage.PrefixFingerIdx + hex.EncodeToString(fp)

	var existing string // set when a concurrent call with the same idempotency key won
	err = s.db.Update(func(tx *storage.Txn) error {
		if prev, err := tx.Get(storage.PrefixIdem + req.IdempotencyKey); err == nil {
			var ir idemRecord
			if err := json.Unmarshal(prev, &ir); err != nil {
				return err
			}
			if ir.OwnerRef != req.OwnerRef || ir.Source != source {
				return fmt.Errorf("%w: idempotency_key was used with other parameters", ErrInvalidArgument)
			}
			existing = ir.KeyID
			return nil
		} else if !errors.Is(err, storage.ErrNotFound) {
			return err
		}

		if _, err := tx.Get(fpKey); err == nil {
			if origin == signerv1.KeyOrigin_KEY_ORIGIN_IMPORTED {
				audit.Set(ctx, "import_rejected", "mnemonic already in use")
				s.log.Warnw("import rejected", "reason", "mnemonic already in use", "owner_ref", req.OwnerRef)
				return ErrImportFailed
			}
			return errors.New("generated mnemonic collides with a stored one") // practically impossible
		} else if !errors.Is(err, storage.ErrNotFound) {
			return err
		}

		// The mnemonic was sealed before this transaction: if a DEK rotation
		// committed meanwhile, the blob is under a key that no longer exists.
		if err := vault.CheckCurrent(tx, rec.Sealed); err != nil {
			return err
		}

		if err := tx.Set(keyKey(keyID), raw); err != nil {
			return err
		}
		if err := tx.Set(fpKey, []byte(keyID)); err != nil {
			return err
		}
		if err := tx.Set(storage.PrefixIdem+req.IdempotencyKey, idem); err != nil {
			return err
		}
		for _, b := range req.ProcessingWallets {
			if err := tx.Set(bindingKey(keyID, b.Chain, b.EvmChainId), []byte(strconv.FormatUint(uint64(b.Sequence), 10))); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if existing != "" {
		r, err := s.loadKey(existing)
		if err != nil {
			return nil, err
		}
		audit.Set(ctx, "result", "idempotent_repeat", "created_key_id", existing)
		return r.response(existing), nil
	}
	audit.Set(ctx, "result", "created", "created_key_id", keyID, "origin", origin.String(),
		"master_fingerprint", rec.MasterFingerprint, "account_keys", strconv.Itoa(len(rec.AccountKeys)),
		"processing_wallets", strconv.Itoa(len(req.ProcessingWallets)))
	return rec.response(keyID), nil
}

func (s *Service) validateCreate(req *signerv1.CreateKeyRequest) error {
	if l := len(req.IdempotencyKey); l == 0 || l > maxIdempotencyLen {
		return fmt.Errorf("%w: idempotency_key must be 1..%d bytes", ErrInvalidArgument, maxIdempotencyLen)
	}
	if l := len(req.OwnerRef); l == 0 || l > maxOwnerRefLen {
		return fmt.Errorf("%w: owner_ref must be 1..%d bytes", ErrInvalidArgument, maxOwnerRefLen)
	}
	seen := map[string]bool{}
	for _, b := range req.ProcessingWallets {
		if err := s.opts.Networks.validateBinding(b); err != nil {
			return err
		}
		k := bindingKey("", b.GetChain(), b.GetEvmChainId())
		if seen[k] {
			return fmt.Errorf("%w: duplicate processing wallet binding for %s", ErrInvalidArgument, b.Chain)
		}
		seen[k] = true
	}
	// Fail fast instead of after the expensive derivation.
	if st, _ := s.vault.Status(); st != vault.StateUnlocked {
		if st == vault.StateUninitialized {
			return vault.ErrUninitialized
		}
		return vault.ErrLocked
	}
	return nil
}

// idempotent returns the stored response for a known idempotency key.
func (s *Service) idempotent(idemKey, ownerRef, source string) (*signerv1.CreateKeyResponse, error) {
	raw, err := s.db.Get(storage.PrefixIdem + idemKey)
	if errors.Is(err, storage.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var ir idemRecord
	if err := json.Unmarshal(raw, &ir); err != nil {
		return nil, err
	}
	if ir.OwnerRef != ownerRef || ir.Source != source {
		return nil, fmt.Errorf("%w: idempotency_key was used with other parameters", ErrInvalidArgument)
	}
	r, err := s.loadKey(ir.KeyID)
	if err != nil {
		return nil, err
	}
	return r.response(ir.KeyID), nil
}

func generateMnemonic(words uint32) ([]byte, error) {
	var n int
	switch words {
	case 0, 24:
		n = 32
	case 12:
		n = 16
	default:
		return nil, fmt.Errorf("%w: word_count must be 12 or 24", ErrInvalidArgument)
	}
	entropy := make([]byte, n)
	defer clear(entropy)
	if _, err := rand.Read(entropy); err != nil {
		return nil, err
	}
	return derive.MnemonicFromEntropy(entropy)
}

// buildRecord derives everything public, signs the account keys and seals the
// secret. Returns the record and the dedup hash of the seed.
func (s *Service) buildRecord(ctx context.Context, keyID string, origin signerv1.KeyOrigin, ownerRef string, mnemonic, passphrase []byte) (*keyRecord, []byte, error) {
	seed, err := derive.Seed(mnemonic, passphrase)
	if err != nil {
		if origin == signerv1.KeyOrigin_KEY_ORIGIN_IMPORTED {
			audit.Set(ctx, "import_rejected", "invalid mnemonic")
			s.log.Warnw("import rejected", "reason", "invalid mnemonic", "owner_ref", ownerRef)
			return nil, nil, ErrImportFailed
		}
		return nil, nil, err
	}
	defer clear(seed)

	fp, err := derive.MasterFingerprint(seed)
	if err != nil {
		return nil, nil, err
	}
	dedup, err := s.vault.KeyedHash("fp", seed)
	if err != nil {
		return nil, nil, err
	}

	rec := &keyRecord{
		Version:           recordVersion,
		Origin:            origin,
		OwnerRef:          ownerRef,
		CreatedAt:         s.opts.Now().UTC(),
		MasterFingerprint: fp,
	}

	for _, b := range s.opts.Networks.accountBranches() {
		p, err := s.opts.Networks.path(b.chain, b.at)
		if err != nil {
			return nil, nil, err
		}
		acc, err := derive.Account(seed, p)
		if err != nil {
			return nil, nil, fmt.Errorf("account key %s: %w", b.chain, err)
		}
		msg, err := attest.AccountPublicKey{
			KeyID:       keyID,
			Chain:       uint32(b.chain), //nolint:gosec // enum
			AddressType: uint32(b.at),    //nolint:gosec // enum
			Path:        acc.Path,
			PublicKey:   acc.PublicKey,
			ChainCode:   acc.ChainCode,
		}.Message()
		if err != nil {
			return nil, nil, err
		}
		sig, err := s.vault.SignIdentity(msg)
		if err != nil {
			return nil, nil, err
		}
		rec.AccountKeys = append(rec.AccountKeys, accountKeyRecord{
			Chain:       b.chain,
			AddressType: b.at,
			Path:        acc.Path,
			PublicKey:   acc.PublicKey[:],
			ChainCode:   acc.ChainCode[:],
			Signature:   sig,
		})
	}

	if rec.Sealed, err = s.vault.SealMnemonic(keyID, mnemonic, passphrase); err != nil {
		return nil, nil, err
	}
	return rec, dedup, nil
}

// ----- public data -----

// GetAccountPublicKeys returns the signed account public keys of a key.
// Works in any vault state: the data is public and stored in the clear.
func (s *Service) GetAccountPublicKeys(keyID string) ([]*signerv1.AccountPublicKey, error) {
	r, err := s.loadKey(keyID)
	if err != nil {
		return nil, err
	}
	return r.accountPublicKeys(keyID), nil
}

// DeriveAddresses derives addresses from the seed (TON, verification).
// Requires an unlocked vault.
func (s *Service) DeriveAddresses(ctx context.Context, keyID string, ds []*signerv1.Derivation) ([]*signerv1.DerivedAddress, error) {
	if len(ds) == 0 || len(ds) > maxDerivations {
		return nil, fmt.Errorf("%w: 1..%d derivations per request", ErrInvalidArgument, maxDerivations)
	}
	paths := make([]derive.Path, len(ds))
	for i, d := range ds {
		if d == nil {
			return nil, fmt.Errorf("%w: derivation %d is empty", ErrInvalidArgument, i)
		}
		p, err := s.opts.Networks.path(d.Chain, d.AddressType)
		if err != nil {
			return nil, err
		}
		if d.Sequence >= 1<<31 {
			return nil, fmt.Errorf("%w: sequence must be below 2^31", ErrInvalidArgument)
		}
		paths[i] = p
	}

	r, err := s.loadKey(keyID)
	if err != nil {
		return nil, err
	}
	seed, err := s.seed(keyID, r)
	if err != nil {
		return nil, err
	}
	defer clear(seed)

	audit.Set(ctx, "derivations", strconv.Itoa(len(ds)))
	out := make([]*signerv1.DerivedAddress, len(ds))
	for i, d := range ds {
		k, err := derive.DeriveKey(seed, paths[i], d.Sequence)
		if err != nil {
			return nil, fmt.Errorf("derive %s/%d: %w", d.Chain, d.Sequence, err)
		}
		out[i] = &signerv1.DerivedAddress{
			Derivation: &signerv1.Derivation{Chain: d.Chain, AddressType: d.AddressType, Sequence: d.Sequence},
			Address:    k.Address,
			PublicKey:  k.Public,
		}
		k.Zero()
	}
	return out, nil
}

// seed opens the key's mnemonic and computes the BIP39 seed. Caller zeroes it.
func (s *Service) seed(keyID string, r *keyRecord) ([]byte, error) {
	m, p, wipe, err := s.vault.OpenMnemonic(keyID, r.Sealed)
	if err != nil {
		return nil, err
	}
	defer wipe()
	return derive.Seed(m, p)
}

// ----- processing wallets -----

// RegisterProcessingWallet adds a write-once binding for a network that has none.
func (s *Service) RegisterProcessingWallet(ctx context.Context, keyID string, b *signerv1.ProcessingWalletBinding) error {
	if err := s.opts.Networks.validateBinding(b); err != nil {
		return err
	}
	audit.Set(ctx, "binding_chain", b.Chain.String(), "binding_evm_chain_id", strconv.FormatUint(b.EvmChainId, 10),
		"binding_sequence", strconv.FormatUint(uint64(b.Sequence), 10))
	if _, err := s.loadKey(keyID); err != nil {
		return err
	}
	return s.db.Update(func(tx *storage.Txn) error {
		k := bindingKey(keyID, b.Chain, b.EvmChainId)
		if _, err := tx.Get(k); err == nil {
			return fmt.Errorf("%w: processing wallet of %s is already bound", ErrAlreadyExists, b.Chain)
		} else if !errors.Is(err, storage.ErrNotFound) {
			return err
		}
		return tx.Set(k, []byte(strconv.FormatUint(uint64(b.Sequence), 10)))
	})
}

// ListProcessingWallets lists the bindings of a key.
func (s *Service) ListProcessingWallets(keyID string) ([]*signerv1.ProcessingWalletBinding, error) {
	if _, err := s.loadKey(keyID); err != nil {
		return nil, err
	}
	var out []*signerv1.ProcessingWalletBinding
	prefix := storage.PrefixProcWal + keyID + "/"
	err := s.db.Scan(prefix, func(k string, v []byte) error {
		var chain, evm, seq uint64
		if _, err := fmt.Sscanf(k[len(prefix):], "%d/%d", &chain, &evm); err != nil {
			return fmt.Errorf("bad binding key %q: %w", k, err)
		}
		seq, err := strconv.ParseUint(string(v), 10, 32)
		if err != nil {
			return fmt.Errorf("bad binding value: %w", err)
		}
		out = append(out, &signerv1.ProcessingWalletBinding{
			Chain:      signerv1.Chain(chain), //nolint:gosec // enum
			EvmChainId: evm,
			Sequence:   uint32(seq),
		})
		return nil
	})
	return out, err
}

// ProcessingSequence returns the bound sequence (for signing policies).
func (s *Service) ProcessingSequence(keyID string, c signerv1.Chain, evmChainID uint64) (uint32, bool, error) {
	v, err := s.db.Get(bindingKey(keyID, c, evmChainID))
	if errors.Is(err, storage.ErrNotFound) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	seq, err := strconv.ParseUint(string(v), 10, 32)
	if err != nil {
		return 0, false, err
	}
	return uint32(seq), true, nil
}

// WithSeed opens the key's BIP39 seed for fn and wipes it afterwards.
// Requires an unlocked vault. fn must not keep the seed.
func (s *Service) WithSeed(keyID string, fn func(seed []byte) error) error {
	r, err := s.loadKey(keyID)
	if err != nil {
		return err
	}
	seed, err := s.seed(keyID, r)
	if err != nil {
		return err
	}
	defer clear(seed)
	return fn(seed)
}

// Network is the derivation network (mainnet/testnet) from config.
func (s *Service) Network() derive.Network { return s.opts.Networks.network() }

// Enabled reports whether a chain is enabled in config.
func (s *Service) Enabled(c signerv1.Chain) bool { return s.opts.Networks.enabled(c) }

// Reencrypt re-seals every secret owned by this package (key records and
// import keys) for vault.RotateDEK, inside its transaction.
func Reencrypt(tx *storage.Txn, rewrap vault.Rewrap) (int, error) {
	type update struct {
		key string
		raw []byte
	}
	var updates []update

	if err := tx.Scan(storage.PrefixKeys, func(k string, v []byte) error {
		var r keyRecord
		if err := json.Unmarshal(v, &r); err != nil {
			return fmt.Errorf("decode %s: %w", k, err)
		}
		sealed, err := rewrap(vault.KeyContext(k[len(storage.PrefixKeys):]), r.Sealed)
		if err != nil {
			return fmt.Errorf("re-seal %s: %w", k, err)
		}
		r.Sealed = sealed
		raw, err := json.Marshal(&r)
		if err != nil {
			return err
		}
		updates = append(updates, update{k, raw})
		return nil
	}); err != nil {
		return 0, err
	}

	if err := tx.Scan(storage.PrefixImportKey, func(k string, v []byte) error {
		var r importKeyRecord
		if err := json.Unmarshal(v, &r); err != nil {
			return fmt.Errorf("decode %s: %w", k, err)
		}
		sealed, err := rewrap(importKeyContext(k[len(storage.PrefixImportKey):]), r.Sealed)
		if err != nil {
			return fmt.Errorf("re-seal %s: %w", k, err)
		}
		r.Sealed = sealed
		raw, err := json.Marshal(&r)
		if err != nil {
			return err
		}
		updates = append(updates, update{k, raw})
		return nil
	}); err != nil {
		return 0, err
	}

	// Write after scanning: do not modify the batch while iterating it.
	for _, u := range updates {
		if err := tx.Set(u.key, u.raw); err != nil {
			return 0, err
		}
	}
	return len(updates), nil
}

// Exists returns ErrNotFound for an unknown key.
func (s *Service) Exists(keyID string) error {
	_, err := s.loadKey(keyID)
	return err
}

// ValidateDerivation checks a derivation against enabled networks.
func (s *Service) ValidateDerivation(d *signerv1.Derivation) error {
	if d == nil {
		return fmt.Errorf("%w: derivation is required", ErrInvalidArgument)
	}
	if d.Sequence >= 1<<31 {
		return fmt.Errorf("%w: sequence must be below 2^31", ErrInvalidArgument)
	}
	_, err := s.opts.Networks.path(d.Chain, d.AddressType)
	return err
}

// EVMChainEnabled reports whether an EVM chain id is in networks.evm_chain_ids.
func (s *Service) EVMChainEnabled(id uint64) bool {
	return s.opts.Networks.enabled(signerv1.Chain_CHAIN_EVM) && slices.Contains(s.opts.Networks.EVMChainIDs, id)
}
