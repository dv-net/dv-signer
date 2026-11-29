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

	"github.com/dv-net/dv-signer/internal/attest"
	"github.com/dv-net/dv-signer/internal/storage"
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
	sealAADDomain     = "dv-signer/seal/v1"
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
	Version        int       `json:"version"`
	KDF            kdf       `json:"kdf"`
	DEK            []byte    `json:"dek"`      // nonce || ciphertext under KEK
	Identity       []byte    `json:"identity"` // nonce || ciphertext under DEK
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
	idPub, idPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		dek.Destroy()
		return "", fmt.Errorf("generate identity key: %w", err)
	}
	identity := memguard.NewBufferFromBytes(idPriv.Seed()) // wipes the source slice
	clear(idPriv)

	k, err := newKDF(v.opts.InitParams)
	if err != nil {
		dek.Destroy()
		identity.Destroy()
		return "", err
	}

	h := &header{
		Version:        headerVersion,
		KDF:            k,
		IdentityPublic: idPub,
		CreatedAt:      v.opts.Now().UTC(),
	}
	if h.DEK, err = wrapDEK(password, k, dek.Bytes()); err != nil {
		dek.Destroy()
		identity.Destroy()
		return "", err
	}
	if h.Identity, err = seal(dek.Bytes(), []byte(identityAADDomain), identity.Bytes()); err != nil {
		dek.Destroy()
		identity.Destroy()
		return "", err
	}

	if err := v.writeHeader(h); err != nil {
		dek.Destroy()
		identity.Destroy()
		return "", err
	}

	v.hdr, v.dek, v.identity = h, dek, identity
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

	if err := v.writeUnlockState(unlockState{}); err != nil {
		dek.Destroy()
		identity.Destroy()
		return 0, err
	}

	v.dek, v.identity = dek, identity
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
}

// ChangePassword re-wraps the DEK under a new password with fresh salt and the
// current InitParams. A wrong old password counts as a failed unlock attempt.
// Works in locked and unlocked state; the state does not change.
func (v *Vault) ChangePassword(oldPassword, newPassword []byte) (attemptsLeft int, err error) {
	if err := checkPassword(newPassword); err != nil {
		return 0, err
	}

	v.mu.Lock()
	defer v.mu.Unlock()

	if v.hdr == nil {
		return 0, ErrUninitialized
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
// Returns nonce || ciphertext.
func (v *Vault) Seal(context, plaintext []byte) ([]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.dek == nil {
		return nil, v.lockedErr()
	}
	return seal(v.dek.Bytes(), sealAAD(context), plaintext)
}

// Open decrypts a Seal result. The caller must zero the plaintext.
func (v *Vault) Open(context, blob []byte) ([]byte, error) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	if v.dek == nil {
		return nil, v.lockedErr()
	}
	return open(v.dek.Bytes(), sealAAD(context), blob)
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

func sealAAD(context []byte) []byte {
	b := make([]byte, 0, len(sealAADDomain)+1+len(context))
	b = append(b, sealAADDomain...)
	b = append(b, 0)
	return append(b, context...)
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
