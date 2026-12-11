// Package vault holds the signer's key encryption hierarchy.
//
//	KEK = Argon2id(master password, salt, params)   -- never stored, wiped right after use
//	DEK = random 32 bytes, stored sealed under KEK  -- in memguard while unlocked
//	identity = Ed25519 seed, stored sealed under DEK -- in memguard while unlocked
//	secrets (mnemonics, TOTP) are sealed under DEK with a context-bound AAD
//
// KDF params and salt live in the vault header, not in the config; the config
// only gives params for Init of a new vault (and for ChangePassword re-wrap).
// Changing the password re-wraps the DEK only; stored secrets are untouched.
//
// Passwords are []byte owned by the caller, who zeroes them after the call.
package vault

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/awnumar/memguard"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/dv-net/dv-signer/internal/storage"
	"github.com/dv-net/dv-signer/pkg/attest"
)

// State of the vault.
type State int

const (
	StateUninitialized State = iota + 1
	StateLocked
	StateUnlocked
	StateCooldown
)

func (s State) String() string {
	switch s {
	case StateUninitialized:
		return "uninitialized"
	case StateLocked:
		return "locked"
	case StateUnlocked:
		return "unlocked"
	case StateCooldown:
		return "cooldown"
	default:
		return "unknown"
	}
}

var (
	ErrUninitialized      = errors.New("vault is not initialized")
	ErrAlreadyInitialized = errors.New("vault is already initialized")
	ErrLocked             = errors.New("vault is locked")
	ErrCooldown           = errors.New("unlock is in cooldown after too many failed attempts")
	ErrWrongPassword      = errors.New("wrong master password")
	ErrWeakPassword       = errors.New("master password must be 12..1024 bytes")
	ErrDecrypt            = errors.New("vault: decryption failed")
	// ErrStaleDEK: the blob was sealed with a DEK that has been rotated away.
	ErrStaleDEK  = errors.New("vault: data sealed with a previous data key")
	ErrNotLocked = errors.New("lock the vault first")
	ErrBusy      = errors.New("a vault key rotation is in progress")
)

const (
	headerVersion = 1
	keySize       = chacha20poly1305.KeySize // 32
	saltSize      = 16

	minPasswordLen = 12
	maxPasswordLen = 1024

	minMemoryKiB = 8 * 1024 // tests; production minimum is enforced by config validation

	dekAADDomain      = "dv-signer/vault/dek/v1"
	identityAADDomain = "dv-signer/vault/identity/v1"
	indexKeyAADDomain = "dv-signer/vault/index-key/v1"
	sealAADDomain     = "dv-signer/seal/v1"

	// Seal blob: blobVersion || dek_id (8) || nonce || ciphertext.
	blobVersion = 1
	dekIDSize   = 8
)

// Params are Argon2id parameters.
type Params struct {
	MemoryKiB uint32 `json:"memory_kib"`
	Time      uint32 `json:"time"`
	Threads   uint8  `json:"threads"`
}

func (p Params) validate() error {
	if p.MemoryKiB < minMemoryKiB || p.Time < 1 || p.Threads < 1 {
		return fmt.Errorf("argon2 params too weak: %+v", p)
	}
	return nil
}

// Options configure a vault.
type Options struct {
	// InitParams are used by Init and by ChangePassword for the new wrap.
	InitParams Params
	// MaxUnlockAttempts failed attempts trigger a cooldown.
	MaxUnlockAttempts int
	UnlockCooldown    time.Duration
	// Now is the clock; time.Now when nil.
	Now func() time.Time
}

type kdf struct {
	Alg    string `json:"alg"`
	Params Params `json:"params"`
	Salt   []byte `json:"salt"`
}

type header struct {
	Version int    `json:"version"`
	KDF     kdf    `json:"kdf"`
	DEK     []byte `json:"dek"` // nonce || ciphertext under KEK
	// DEKID identifies the current DEK; every Seal blob carries it.
	DEKID          []byte    `json:"dek_id"`
	Identity       []byte    `json:"identity"`  // nonce || ciphertext under DEK
	IndexKey       []byte    `json:"index_key"` // nonce || ciphertext under DEK; KeyedHash key
	IdentityPublic []byte    `json:"identity_public"`
	CreatedAt      time.Time `json:"created_at"`
}

type unlockState struct {
	Failed        int   `json:"failed"`
	CooldownUntil int64 `json:"cooldown_until"` // unix seconds, 0 = none
}

// Vault is safe for concurrent use.
type Vault struct {
	db   *storage.DB
	opts Options

	mu       sync.RWMutex
	hdr      *header                // nil when uninitialized
	dek      *memguard.LockedBuffer // nil when locked
	identity *memguard.LockedBuffer // Ed25519 seed, nil when locked
	indexKey *memguard.LockedBuffer // KeyedHash key, nil when locked
	rotating bool                   // RotateDEK in progress: Unlock and ChangePassword wait
}

// New loads the vault header; the vault starts locked (or uninitialized).
func New(db *storage.DB, opts Options) (*Vault, error) {
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.MaxUnlockAttempts < 1 {
		return nil, errors.New("MaxUnlockAttempts must be >= 1")
	}
	if err := opts.InitParams.validate(); err != nil {
		return nil, err
	}

	v := &Vault{db: db, opts: opts}

	raw, err := db.Get(storage.KeyVaultHeader)
	switch {
	case errors.Is(err, storage.ErrNotFound):
		return v, nil
	case err != nil:
		return nil, fmt.Errorf("read vault header: %w", err)
	}

	var h header
	if err := json.Unmarshal(raw, &h); err != nil {
		return nil, fmt.Errorf("decode vault header: %w", err)
	}
	if h.Version != headerVersion || h.KDF.Alg != "argon2id" {
		return nil, fmt.Errorf("unsupported vault header version %d / kdf %q", h.Version, h.KDF.Alg)
	}
	if len(h.IdentityPublic) != ed25519.PublicKeySize {
		return nil, errors.New("vault header: bad identity public key")
	}
	if len(h.DEKID) != dekIDSize || len(h.IndexKey) == 0 {
		return nil, errors.New("vault header: missing dek_id or index_key (created by an older pre-release build: re-init the vault)")
	}
	v.hdr = &h
	return v, nil
}

// Status returns the current state and, in cooldown, when it ends.
func (v *Vault) Status() (State, time.Time) {
	v.mu.RLock()
	defer v.mu.RUnlock()

	switch {
	case v.hdr == nil:
		return StateUninitialized, time.Time{}
	case v.dek != nil:
		return StateUnlocked, time.Time{}
	}
	if until := v.cooldownUntil(); !until.IsZero() {
		return StateCooldown, until
	}
	return StateLocked, time.Time{}
}

// IdentityPublic returns the identity public key; available while locked.
func (v *Vault) IdentityPublic() (ed25519.PublicKey, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.hdr == nil {
		return nil, ErrUninitialized
	}
	return ed25519.PublicKey(append([]byte(nil), v.hdr.IdentityPublic...)), nil
}

// Init creates a new vault and leaves it unlocked. Returns the identity fingerprint.
func (v *Vault) Init(password []byte) (string, error) {
	if err := checkPassword(password); err != nil {
		return "", err
	}

	v.mu.Lock()
	defer v.mu.Unlock()
	if v.hdr != nil {
		return "", ErrAlreadyInitialized
	}

	dek := memguard.NewBufferRandom(keySize)
	index := memguard.NewBufferRandom(keySize)
	idPub, idPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		dek.Destroy()
		index.Destroy()
		return "", fmt.Errorf("generate identity key: %w", err)
	}
	identity := memguard.NewBufferFromBytes(idPriv.Seed()) // wipes the source slice
	clear(idPriv)

	fail := func(err error) (string, error) {
		dek.Destroy()
		index.Destroy()
		identity.Destroy()
		return "", err
	}

	k, err := newKDF(v.opts.InitParams)
	if err != nil {
		return fail(err)
	}
	dekID, err := newDEKID()
	if err != nil {
		return fail(err)
	}

	h := &header{
		Version:        headerVersion,
		KDF:            k,
		DEKID:          dekID,
		IdentityPublic: idPub,
		CreatedAt:      v.opts.Now().UTC(),
	}
	if h.DEK, err = wrapDEK(password, k, dek.Bytes()); err != nil {
		return fail(err)
	}
	if h.Identity, err = seal(dek.Bytes(), []byte(identityAADDomain), identity.Bytes()); err != nil {
		return fail(err)
	}
	if h.IndexKey, err = seal(dek.Bytes(), []byte(indexKeyAADDomain), index.Bytes()); err != nil {
		return fail(err)
	}

	if err := v.writeHeader(h); err != nil {
		return fail(err)
	}

	v.hdr, v.dek, v.identity, v.indexKey = h, dek, identity, index
	return attest.Fingerprint(idPub), nil
}

// Unlock derives the KEK and loads DEK and identity key into protected memory.
// On failure it returns the number of attempts left before cooldown.
func (v *Vault) Unlock(password []byte) (attemptsLeft int, err error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.hdr == nil {
		return 0, ErrUninitialized
	}
	if v.dek != nil {
		return v.opts.MaxUnlockAttempts, nil
	}
	if v.rotating {
		return 0, ErrBusy
	}
	if !v.cooldownUntil().IsZero() {
		return 0, ErrCooldown
	}

	dek, err := unwrapDEK(password, v.hdr.KDF, v.hdr.DEK)
	if err != nil {
		left, ferr := v.recordFailure()
		if ferr != nil {
			return 0, ferr
		}
		return left, ErrWrongPassword
	}

	seed, err := open(dek.Bytes(), []byte(identityAADDomain), v.hdr.Identity)
	if err != nil {
		dek.Destroy()
		return 0, fmt.Errorf("open identity key: %w", err)
	}
	identity := memguard.NewBufferFromBytes(seed)

	idx, err := open(dek.Bytes(), []byte(indexKeyAADDomain), v.hdr.IndexKey)
	if err != nil {
		dek.Destroy()
		identity.Destroy()
		return 0, fmt.Errorf("open index key: %w", err)
	}
	index := memguard.NewBufferFromBytes(idx)

	if err := v.writeUnlockState(unlockState{}); err != nil {
		dek.Destroy()
		identity.Destroy()
		index.Destroy()
		return 0, err
	}

	v.dek, v.identity, v.indexKey = dek, identity, index
	return v.opts.MaxUnlockAttempts, nil
}

// Lock wipes DEK and identity key from memory.
func (v *Vault) Lock() {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.lockLocked()
}

func (v *Vault) lockLocked() {
	if v.dek != nil {
		v.dek.Destroy()
		v.dek = nil
	}
	if v.identity != nil {
		v.identity.Destroy()
		v.identity = nil
	}
	if v.indexKey != nil {
		v.indexKey.Destroy()
		v.indexKey = nil
	}
}

// ChangePassword re-wraps the DEK under a new password with fresh salt and the
// current InitParams. A wrong old password counts as a failed unlock attempt.
// Works in locked and unlocked state; the state does not change. The DEK
// stays the same; use RotateDEK when the password may have leaked.
// The database is compacted afterwards so the old header leaves its files.
func (v *Vault) ChangePassword(oldPassword, newPassword []byte) (attemptsLeft int, err error) {
	if attemptsLeft, err = v.changePassword(oldPassword, newPassword); err != nil {
		return attemptsLeft, err
	}
	if err := v.db.Compact(); err != nil {
		return attemptsLeft, fmt.Errorf("password changed, but compaction failed: %w", err)
	}
	return attemptsLeft, nil
}

func (v *Vault) changePassword(oldPassword, newPassword []byte) (int, error) {
	if err := checkPassword(newPassword); err != nil {
		return 0, err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if v.hdr == nil {
		return 0, ErrUninitialized
	}
	if v.rotating {
		return 0, ErrBusy
	}
	if !v.cooldownUntil().IsZero() {
		return 0, ErrCooldown
	}

	dek, err := unwrapDEK(oldPassword, v.hdr.KDF, v.hdr.DEK)
	if err != nil {
		left, ferr := v.recordFailure()
		if ferr != nil {
			return 0, ferr
		}
		return left, ErrWrongPassword
	}
	defer dek.Destroy()

	k, err := newKDF(v.opts.InitParams)
	if err != nil {
		return 0, err
	}
	wrapped, err := wrapDEK(newPassword, k, dek.Bytes())
	if err != nil {
		return 0, err
	}

	h := *v.hdr
	h.KDF, h.DEK = k, wrapped
	if err := v.writeHeader(&h); err != nil {
		return 0, err
	}
	if err := v.writeUnlockState(unlockState{}); err != nil {
		return 0, err
	}
	v.hdr = &h
	return v.opts.MaxUnlockAttempts, nil
}

// VerifyPassword checks the master password of an unlocked vault (repeated
// for ExportMnemonic: access to the admin socket alone is not enough). A wrong
// password counts as a failed unlock attempt; the cooldown blocks it too.
func (v *Vault) VerifyPassword(password []byte) error {
	v.mu.Lock()
	defer v.mu.Unlock()

	if v.dek == nil {
		return v.lockedErr()
	}
	if !v.cooldownUntil().IsZero() {
		return ErrCooldown
	}
	dek, err := unwrapDEK(password, v.hdr.KDF, v.hdr.DEK)
	if err != nil {
		left, ferr := v.recordFailure()
		if ferr != nil {
			return ferr
		}
		return fmt.Errorf("%w (%d attempts left before cooldown)", ErrWrongPassword, left)
	}
	dek.Destroy()
	return v.writeUnlockState(unlockState{})
}

// SignIdentity signs msg with the identity key (attestations of account
// public keys and cold wallet lists). Requires an unlocked vault.
func (v *Vault) SignIdentity(msg []byte) ([]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.identity == nil {
		return nil, v.lockedErr()
	}

	priv := ed25519.NewKeyFromSeed(v.identity.Bytes())
	defer clear(priv)
	return ed25519.Sign(priv, msg), nil
}

// Seal encrypts plaintext under the DEK. context binds the ciphertext to its
// place (e.g. "key\x00<key_id>"): opening it under another context fails.
// Returns blobVersion || dek_id || nonce || ciphertext.
func (v *Vault) Seal(context, plaintext []byte) ([]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.dek == nil {
		return nil, v.lockedErr()
	}
	return sealBlob(v.dek.Bytes(), v.hdr.DEKID, context, plaintext)
}

// Open decrypts a Seal result. The caller must zero the plaintext.
func (v *Vault) Open(context, blob []byte) ([]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.dek == nil {
		return nil, v.lockedErr()
	}
	return openBlob(v.dek.Bytes(), v.hdr.DEKID, context, blob)
}

// CheckCurrent reports ErrStaleDEK when blob was not sealed with the DEK of
// the vault header as seen by tx. Callers that seal outside a transaction and
// store inside one (CreateKey) use it so a DEK rotation committed in between
// can not leave a record nobody can open.
func CheckCurrent(tx *storage.Txn, blob []byte) error {
	raw, err := tx.Get(storage.KeyVaultHeader)
	if err != nil {
		return fmt.Errorf("read vault header: %w", err)
	}
	var h header
	if err := json.Unmarshal(raw, &h); err != nil {
		return fmt.Errorf("decode vault header: %w", err)
	}
	if len(blob) < 1+dekIDSize || blob[0] != blobVersion || !bytes.Equal(blob[1:1+dekIDSize], h.DEKID) {
		return ErrStaleDEK
	}
	return nil
}

// Rewrap re-encrypts one Seal blob from the old DEK to the new one (same context).
type Rewrap func(context, blob []byte) ([]byte, error)

// RotateDEK replaces the DEK and the master password: it generates a new DEK,
// re-encrypts the identity key, the index key and every sealed record
// (reencrypt walks the records and calls rewrap) and writes the new header,
// all in one transaction. Afterwards neither the old password nor any copy
// of the database made before can decrypt what is stored now.
//
// The vault must be locked: nothing seals or signs during the rotation. The
// identity key and the index key keep their values (attestations and the
// dedup index stay valid). Returns the number of re-encrypted records.
// The database is compacted afterwards.
func (v *Vault) RotateDEK(oldPassword, newPassword []byte, reencrypt func(tx *storage.Txn, rewrap Rewrap) (int, error)) (attemptsLeft, records int, err error) {
	if err := checkPassword(newPassword); err != nil {
		return 0, 0, err
	}
	if reencrypt == nil {
		return 0, 0, errors.New("vault: RotateDEK needs a re-encryption function")
	}

	v.mu.Lock()
	switch {
	case v.hdr == nil:
		v.mu.Unlock()
		return 0, 0, ErrUninitialized
	case v.rotating:
		v.mu.Unlock()
		return 0, 0, ErrBusy
	case v.dek != nil:
		v.mu.Unlock()
		return 0, 0, ErrNotLocked
	case !v.cooldownUntil().IsZero():
		v.mu.Unlock()
		return 0, 0, ErrCooldown
	}
	oldDEK, err := unwrapDEK(oldPassword, v.hdr.KDF, v.hdr.DEK)
	if err != nil {
		left, ferr := v.recordFailure()
		v.mu.Unlock()
		if ferr != nil {
			return 0, 0, ferr
		}
		return left, 0, ErrWrongPassword
	}
	base := *v.hdr
	baseRaw, err := v.db.Get(storage.KeyVaultHeader)
	if err != nil {
		v.mu.Unlock()
		oldDEK.Destroy()
		return 0, 0, err
	}
	// Do not hold mu across the storage transaction (lock order is storage, then vault);
	// the flag keeps Unlock and ChangePassword out meanwhile.
	v.rotating = true
	v.mu.Unlock()
	defer func() {
		v.mu.Lock()
		v.rotating = false
		v.mu.Unlock()
	}()
	defer oldDEK.Destroy()

	newDEK := memguard.NewBufferRandom(keySize)
	defer newDEK.Destroy()
	dekID, err := newDEKID()
	if err != nil {
		return 0, 0, err
	}
	k, err := newKDF(v.opts.InitParams)
	if err != nil {
		return 0, 0, err
	}

	h := base
	h.KDF, h.DEKID = k, dekID
	if h.DEK, err = wrapDEK(newPassword, k, newDEK.Bytes()); err != nil {
		return 0, 0, err
	}
	for _, f := range []struct {
		dst    *[]byte
		src    []byte
		domain string
	}{{&h.Identity, base.Identity, identityAADDomain}, {&h.IndexKey, base.IndexKey, indexKeyAADDomain}} {
		pt, err := open(oldDEK.Bytes(), []byte(f.domain), f.src)
		if err != nil {
			return 0, 0, fmt.Errorf("open %s: %w", f.domain, err)
		}
		*f.dst, err = seal(newDEK.Bytes(), []byte(f.domain), pt)
		clear(pt)
		if err != nil {
			return 0, 0, err
		}
	}
	newRaw, err := json.Marshal(&h)
	if err != nil {
		return 0, 0, err
	}
	resetRaw, _ := json.Marshal(unlockState{})

	rewrap := func(context, blob []byte) ([]byte, error) {
		pt, err := openBlob(oldDEK.Bytes(), base.DEKID, context, blob)
		if err != nil {
			return nil, err
		}
		defer clear(pt)
		return sealBlob(newDEK.Bytes(), dekID, context, pt)
	}

	err = v.db.Update(func(tx *storage.Txn) error {
		cur, err := tx.Get(storage.KeyVaultHeader)
		if err != nil {
			return err
		}
		if !bytes.Equal(cur, baseRaw) {
			return errors.New("vault header changed during rotation")
		}
		if records, err = reencrypt(tx, rewrap); err != nil {
			return fmt.Errorf("re-encrypt records: %w", err)
		}
		if err := tx.Set(storage.KeyVaultHeader, newRaw); err != nil {
			return err
		}
		return tx.Set(storage.KeyUnlockState, resetRaw)
	})
	if err != nil {
		return 0, 0, err
	}

	v.mu.Lock()
	v.hdr = &h
	v.mu.Unlock()

	if err := v.db.Compact(); err != nil {
		return v.opts.MaxUnlockAttempts, records, fmt.Errorf("key rotated, but compaction failed: %w", err)
	}
	return v.opts.MaxUnlockAttempts, records, nil
}

// Close locks the vault. Call memguard.Purge on process exit as well.
func (v *Vault) Close() { v.Lock() }

func (v *Vault) lockedErr() error {
	if v.hdr == nil {
		return ErrUninitialized
	}
	return ErrLocked
}

// ----- unlock attempts -----

func (v *Vault) loadUnlockState() unlockState {
	var s unlockState
	raw, err := v.db.Get(storage.KeyUnlockState)
	if err != nil {
		return s // not found (or unreadable): no failures recorded
	}
	_ = json.Unmarshal(raw, &s)
	return s
}

// cooldownUntil returns the end of an active cooldown or zero time. Caller holds mu.
func (v *Vault) cooldownUntil() time.Time {
	s := v.loadUnlockState()
	if s.CooldownUntil == 0 {
		return time.Time{}
	}
	until := time.Unix(s.CooldownUntil, 0)
	if !v.opts.Now().Before(until) {
		return time.Time{}
	}
	return until
}

// recordFailure persists a failed attempt and starts a cooldown when the
// limit is reached. Caller holds mu.
func (v *Vault) recordFailure() (attemptsLeft int, err error) {
	s := v.loadUnlockState()
	if s.CooldownUntil != 0 && !v.opts.Now().Before(time.Unix(s.CooldownUntil, 0)) {
		s = unlockState{} // previous cooldown is over
	}
	s.Failed++
	left := v.opts.MaxUnlockAttempts - s.Failed
	if left <= 0 {
		s = unlockState{CooldownUntil: v.opts.Now().Add(v.opts.UnlockCooldown).Unix()}
		left = 0
	}
	if err := v.writeUnlockState(s); err != nil {
		return 0, err
	}
	return left, nil
}

func (v *Vault) writeUnlockState(s unlockState) error {
	raw, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := v.db.Set(storage.KeyUnlockState, raw); err != nil {
		return fmt.Errorf("write unlock state: %w", err)
	}
	return nil
}

func (v *Vault) writeHeader(h *header) error {
	raw, err := json.Marshal(h)
	if err != nil {
		return err
	}
	if err := v.db.Set(storage.KeyVaultHeader, raw); err != nil {
		return fmt.Errorf("write vault header: %w", err)
	}
	return nil
}

// ----- crypto -----

func checkPassword(p []byte) error {
	if len(p) < minPasswordLen || len(p) > maxPasswordLen {
		return ErrWeakPassword
	}
	return nil
}

func newKDF(p Params) (kdf, error) {
	if err := p.validate(); err != nil {
		return kdf{}, err
	}
	salt := make([]byte, saltSize)
	if _, err := rand.Read(salt); err != nil {
		return kdf{}, fmt.Errorf("salt: %w", err)
	}
	return kdf{Alg: "argon2id", Params: p, Salt: salt}, nil
}

func deriveKEK(password []byte, k kdf) []byte {
	return argon2.IDKey(password, k.Salt, k.Params.Time, k.Params.MemoryKiB, k.Params.Threads, keySize)
}

// dekAAD binds the wrapped DEK to its KDF params and salt.
func dekAAD(k kdf) []byte {
	b := make([]byte, 0, len(dekAADDomain)+1+len(k.Salt)+9)
	b = append(b, dekAADDomain...)
	b = append(b, 0)
	b = append(b, k.Salt...)
	b = binary.BigEndian.AppendUint32(b, k.Params.MemoryKiB)
	b = binary.BigEndian.AppendUint32(b, k.Params.Time)
	return append(b, k.Params.Threads)
}

func wrapDEK(password []byte, k kdf, dek []byte) ([]byte, error) {
	kek := deriveKEK(password, k)
	defer clear(kek)
	return seal(kek, dekAAD(k), dek)
}

func unwrapDEK(password []byte, k kdf, wrapped []byte) (*memguard.LockedBuffer, error) {
	kek := deriveKEK(password, k)
	defer clear(kek)
	dek, err := open(kek, dekAAD(k), wrapped)
	if err != nil {
		return nil, err
	}
	if len(dek) != keySize {
		clear(dek)
		return nil, ErrDecrypt
	}
	return memguard.NewBufferFromBytes(dek), nil // wipes dek
}

func sealAAD(dekID, context []byte) []byte {
	b := make([]byte, 0, len(sealAADDomain)+1+len(dekID)+len(context))
	b = append(b, sealAADDomain...)
	b = append(b, 0)
	b = append(b, dekID...)
	return append(b, context...)
}

func sealBlob(dek, dekID, context, plaintext []byte) ([]byte, error) {
	ct, err := seal(dek, sealAAD(dekID, context), plaintext)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, 1+len(dekID)+len(ct))
	out = append(out, blobVersion)
	out = append(out, dekID...)
	return append(out, ct...), nil
}

func openBlob(dek, dekID, context, blob []byte) ([]byte, error) {
	if len(blob) < 1+dekIDSize || blob[0] != blobVersion {
		return nil, ErrDecrypt
	}
	if !bytes.Equal(blob[1:1+dekIDSize], dekID) {
		return nil, ErrStaleDEK
	}
	return open(dek, sealAAD(dekID, context), blob[1+dekIDSize:])
}

func newDEKID() ([]byte, error) {
	id := make([]byte, dekIDSize)
	if _, err := rand.Read(id); err != nil {
		return nil, fmt.Errorf("dek id: %w", err)
	}
	return id, nil
}

func seal(key, aad, plaintext []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("aead: %w", err)
	}
	out := make([]byte, chacha20poly1305.NonceSizeX, chacha20poly1305.NonceSizeX+len(plaintext)+aead.Overhead())
	if _, err := rand.Read(out); err != nil {
		return nil, fmt.Errorf("nonce: %w", err)
	}
	return aead.Seal(out, out, plaintext, aad), nil
}

func open(key, aad, blob []byte) ([]byte, error) {
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, fmt.Errorf("aead: %w", err)
	}
	if len(blob) < chacha20poly1305.NonceSizeX+aead.Overhead() {
		return nil, ErrDecrypt
	}
	nonce, ct := blob[:chacha20poly1305.NonceSizeX], blob[chacha20poly1305.NonceSizeX:]
	pt, err := aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}
