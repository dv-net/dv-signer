package vault

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/dv-net/dv-signer/internal/attest"
	"github.com/dv-net/dv-signer/internal/storage"
)

// Fast params for tests; production minimum is enforced by config validation.
var testParams = Params{MemoryKiB: 8 * 1024, Time: 1, Threads: 1}

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) add(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

type env struct {
	t     *testing.T
	dir   string
	db    *storage.DB
	clock *clock
}

func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, dir: filepath.Join(t.TempDir(), "db"), clock: &clock{t: time.Unix(1_800_000_000, 0)}}
	e.reopenDB()
	t.Cleanup(func() { _ = e.db.Close() })
	return e
}

func (e *env) reopenDB() {
	e.t.Helper()
	if e.db != nil {
		_ = e.db.Close()
	}
	db, err := storage.Open(e.dir, 8)
	if err != nil {
		e.t.Fatal(err)
	}
	e.db = db
}

func (e *env) vault() *Vault {
	e.t.Helper()
	v, err := New(e.db, Options{
		InitParams:        testParams,
		MaxUnlockAttempts: 3,
		UnlockCooldown:    15 * time.Minute,
		Now:               e.clock.now,
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return v
}

var (
	pw    = []byte("correct horse battery staple")
	pwBad = []byte("wrong password 12345")
)

func mustState(t *testing.T, v *Vault, want State) {
	t.Helper()
	if got, _ := v.Status(); got != want {
		t.Fatalf("state %s, want %s", got, want)
	}
}

func TestLifecycle(t *testing.T) {
	e := newEnv(t)
	v := e.vault()
	mustState(t, v, StateUninitialized)

	if _, err := v.Unlock(pw); !errors.Is(err, ErrUninitialized) {
		t.Fatalf("unlock before init: %v", err)
	}
	if _, err := v.Seal([]byte("c"), []byte("x")); !errors.Is(err, ErrUninitialized) {
		t.Fatalf("seal before init: %v", err)
	}

	fp, err := v.Init(pw)
	if err != nil {
		t.Fatal(err)
	}
	mustState(t, v, StateUnlocked)
	pub, err := v.IdentityPublic()
	if err != nil || fp != attest.Fingerprint(pub) {
		t.Fatalf("fingerprint %s does not match identity key: %v", fp, err)
	}
	if _, err := v.Init(pw); !errors.Is(err, ErrAlreadyInitialized) {
		t.Fatalf("second init: %v", err)
	}

	blob, err := v.Seal([]byte("ctx"), []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}

	v.Lock()
	mustState(t, v, StateLocked)
	if _, err := v.Open([]byte("ctx"), blob); !errors.Is(err, ErrLocked) {
		t.Fatalf("open while locked: %v", err)
	}
	if _, err := v.SignIdentity([]byte("m")); !errors.Is(err, ErrLocked) {
		t.Fatalf("sign while locked: %v", err)
	}
	if _, err := v.IdentityPublic(); err != nil {
		t.Fatalf("identity public must be available while locked: %v", err)
	}

	// Restart: a new process loads the header and starts locked.
	e.reopenDB()
	v = e.vault()
	mustState(t, v, StateLocked)

	if _, err := v.Unlock(pw); err != nil {
		t.Fatal(err)
	}
	mustState(t, v, StateUnlocked)
	pt, err := v.Open([]byte("ctx"), blob)
	if err != nil || string(pt) != "secret" {
		t.Fatalf("open after restart: %q, %v", pt, err)
	}
	pub2, _ := v.IdentityPublic()
	if !bytes.Equal(pub, pub2) {
		t.Fatal("identity key changed across restart")
	}

	sig, err := v.SignIdentity([]byte("msg"))
	if err != nil {
		t.Fatal(err)
	}
	if !ed25519.Verify(pub, []byte("msg"), sig) {
		t.Fatal("identity signature does not verify")
	}
}

func TestSealContextBinding(t *testing.T) {
	e := newEnv(t)
	v := e.vault()
	if _, err := v.Init(pw); err != nil {
		t.Fatal(err)
	}

	blob, err := v.Seal([]byte("key\x00a"), []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Open([]byte("key\x00b"), blob); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("open under another context: %v", err)
	}
	blob[len(blob)-1] ^= 1
	if _, err := v.Open([]byte("key\x00a"), blob); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("open tampered: %v", err)
	}
	if _, err := v.Open([]byte("key\x00a"), []byte{1, 2}); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("open short: %v", err)
	}
}

func TestCooldownSurvivesRestart(t *testing.T) {
	e := newEnv(t)
	v := e.vault()
	if _, err := v.Init(pw); err != nil {
		t.Fatal(err)
	}
	v.Lock()

	for want := 2; want >= 1; want-- {
		left, err := v.Unlock(pwBad)
		if !errors.Is(err, ErrWrongPassword) || left != want {
			t.Fatalf("attempt: left %d, %v; want %d", left, err, want)
		}
	}

	// Restart in the middle: the counter persists.
	e.reopenDB()
	v = e.vault()
	left, err := v.Unlock(pwBad)
	if !errors.Is(err, ErrWrongPassword) || left != 0 {
		t.Fatalf("third attempt: left %d, %v", left, err)
	}

	st, until := v.Status()
	if st != StateCooldown || !until.Equal(e.clock.now().Add(15*time.Minute)) {
		t.Fatalf("state %s until %v", st, until)
	}
	// Even the right password is refused during cooldown (and Argon2 is not run).
	if _, err := v.Unlock(pw); !errors.Is(err, ErrCooldown) {
		t.Fatalf("unlock in cooldown: %v", err)
	}
	if _, err := v.ChangePassword(pw, []byte("another long password")); !errors.Is(err, ErrCooldown) {
		t.Fatalf("change password in cooldown: %v", err)
	}

	e.reopenDB()
	v = e.vault()
	mustState(t, v, StateCooldown)

	e.clock.add(15 * time.Minute)
	mustState(t, v, StateLocked)
	if _, err := v.Unlock(pw); err != nil {
		t.Fatalf("unlock after cooldown: %v", err)
	}
	v.Lock()

	// Success resets the counter: two failures do not trigger a cooldown.
	for range 2 {
		if _, err := v.Unlock(pwBad); !errors.Is(err, ErrWrongPassword) {
			t.Fatal(err)
		}
	}
	mustState(t, v, StateLocked)
}

func TestChangePassword(t *testing.T) {
	e := newEnv(t)
	v := e.vault()
	if _, err := v.Init(pw); err != nil {
		t.Fatal(err)
	}
	blob, err := v.Seal([]byte("c"), []byte("secret"))
	if err != nil {
		t.Fatal(err)
	}
	v.Lock()

	newPw := []byte("a brand new master password")
	if _, err := v.ChangePassword(pwBad, newPw); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("wrong old password: %v", err)
	}
	if _, err := v.ChangePassword(pw, []byte("short")); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("weak new password: %v", err)
	}
	if _, err := v.ChangePassword(pw, newPw); err != nil {
		t.Fatal(err)
	}
	mustState(t, v, StateLocked)

	e.reopenDB()
	v = e.vault()
	if _, err := v.Unlock(pw); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("old password after change: %v", err)
	}
	if _, err := v.Unlock(newPw); err != nil {
		t.Fatalf("new password: %v", err)
	}
	// Secrets sealed before the change still open: only the DEK was re-wrapped.
	pt, err := v.Open([]byte("c"), blob)
	if err != nil || string(pt) != "secret" {
		t.Fatalf("open after password change: %q, %v", pt, err)
	}
}

func TestHeaderKDFParamsAreBound(t *testing.T) {
	e := newEnv(t)
	v := e.vault()
	if _, err := v.Init(pw); err != nil {
		t.Fatal(err)
	}

	raw, err := e.db.Get(storage.KeyVaultHeader)
	if err != nil {
		t.Fatal(err)
	}
	var h header
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	h.KDF.Params.Time++ // an attacker with disk access tampers with params
	raw, _ = json.Marshal(h)
	if err := e.db.Set(storage.KeyVaultHeader, raw); err != nil {
		t.Fatal(err)
	}

	v = e.vault()
	if _, err := v.Unlock(pw); !errors.Is(err, ErrWrongPassword) {
		t.Fatalf("unlock with tampered params: %v", err)
	}
}

func TestWeakPasswordAndParams(t *testing.T) {
	e := newEnv(t)
	v := e.vault()
	if _, err := v.Init([]byte("short")); !errors.Is(err, ErrWeakPassword) {
		t.Fatalf("init weak password: %v", err)
	}
	if _, err := New(e.db, Options{InitParams: Params{MemoryKiB: 1024, Time: 1, Threads: 1}, MaxUnlockAttempts: 1}); err == nil {
		t.Fatal("too weak argon2 params must be rejected")
	}
}

func TestMnemonicRecord(t *testing.T) {
	e := newEnv(t)
	v := e.vault()
	if _, err := v.Init(pw); err != nil {
		t.Fatal(err)
	}

	m := []byte("abandon  abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about")
	for _, pass := range [][]byte{nil, []byte("TREZOR")} {
		blob, err := v.SealMnemonic("k1", m, pass)
		if err != nil {
			t.Fatal(err)
		}
		gm, gp, wipe, err := v.OpenMnemonic("k1", blob)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(gm, m) || !bytes.Equal(gp, pass) {
			t.Fatalf("round trip: %q %q", gm, gp)
		}
		wipe()
		if !bytes.Equal(gm, make([]byte, len(gm))) {
			t.Fatal("wipe must zero the mnemonic")
		}

		if _, _, _, err := v.OpenMnemonic("k2", blob); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("record of another key must not open: %v", err)
		}
	}
	if _, err := v.SealMnemonic("k1", nil, nil); err == nil {
		t.Fatal("empty mnemonic must be rejected")
	}
}

func TestConcurrentUseAndLock(t *testing.T) {
	e := newEnv(t)
	v := e.vault()
	if _, err := v.Init(pw); err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for range 50 {
				blob, err := v.Seal([]byte("c"), []byte("x"))
				if err != nil {
					if !errors.Is(err, ErrLocked) {
						t.Error(err)
					}
					return
				}
				if _, err := v.Open([]byte("c"), blob); err != nil && !errors.Is(err, ErrLocked) {
					t.Error(err)
				}
			}
		})
	}
	v.Lock()
	wg.Wait()
}
