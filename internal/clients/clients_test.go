package clients

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"path/filepath"
	"testing"
	"time"

	"github.com/dv-net/mx/logger"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/config"
	"github.com/dv-net/dv-signer/internal/storage"
)

func pin(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func open(t *testing.T) *storage.DB {
	t.Helper()
	db, err := storage.Open(filepath.Join(t.TempDir(), "db"), 8, logger.ForTests(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestJoinPersistsAndReloads(t *testing.T) {
	db := open(t)
	static := []config.Client{{Name: "mon", Role: "monitoring", Pin: pin("mon")}}
	r, err := New(db, static, nil)
	if err != nil {
		t.Fatal(err)
	}
	if r.JoinOpen() {
		t.Fatal("open without tokens")
	}

	secret, _, err := r.CreateToken("", signerv1.Role_ROLE_UNSPECIFIED, 0, false)
	if err != nil {
		t.Fatal(err)
	}
	if !r.JoinOpen() {
		t.Fatal("token not open")
	}
	c, err := r.Join(pin("proc"), secret)
	if err != nil {
		t.Fatal(err)
	}
	if c.Name != DefaultName || c.Role != signerv1.Role_ROLE_PROCESSING || c.Source != SourceJoined {
		t.Fatalf("joined %+v", c)
	}
	if r.JoinOpen() {
		t.Fatal("token not consumed")
	}
	if _, err := r.Join(pin("other"), secret); !errors.Is(err, ErrBadSecret) {
		t.Fatalf("reused secret: %v", err)
	}

	// A new registry (restart) sees the joined client, and no tokens.
	r2, err := New(db, static, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := r2.Lookup(pin("proc")); !ok || got.Name != DefaultName {
		t.Fatalf("after reload: %+v %v", got, ok)
	}
	if list := r2.List(); len(list) != 2 || list[0].Source != SourceConfig || list[1].Source != SourceJoined {
		t.Fatalf("list %+v", list)
	}

	if _, err := r2.Remove(pin("mon")); !errors.Is(err, ErrFromConfig) {
		t.Fatalf("remove config client: %v", err)
	}
	if _, err := r2.Remove(pin("proc")); err != nil {
		t.Fatal(err)
	}
	if _, err := r2.Remove(pin("proc")); !errors.Is(err, ErrNotFound) {
		t.Fatalf("remove twice: %v", err)
	}
	r3, _ := New(db, static, nil)
	if _, ok := r3.Lookup(pin("proc")); ok {
		t.Fatal("removed client came back after reload")
	}
}

func TestTokenExpires(t *testing.T) {
	db := open(t)
	clk := &clock{t: time.Unix(1_000_000, 0)}
	r, _ := New(db, nil, clk.now)

	secret, exp, err := r.CreateToken("p", signerv1.Role_ROLE_PROCESSING, time.Minute, false)
	if err != nil || !exp.Equal(clk.t.Add(time.Minute)) {
		t.Fatal(err, exp)
	}
	clk.t = clk.t.Add(time.Minute)
	if r.JoinOpen() {
		t.Fatal("expired token still open")
	}
	if _, err := r.Join(pin("p"), secret); !errors.Is(err, ErrBadSecret) {
		t.Fatalf("expired: %v", err)
	}
}

func TestWrongSecretsCloseTokens(t *testing.T) {
	db := open(t)
	r, _ := New(db, nil, nil)
	secret, _, _ := r.CreateToken("p", signerv1.Role_ROLE_PROCESSING, time.Hour, false)
	for range maxFailures {
		if _, err := r.Join(pin("x"), []byte("not the secret!!")); !errors.Is(err, ErrBadSecret) {
			t.Fatal(err)
		}
	}
	if r.JoinOpen() {
		t.Fatal("tokens still open after a burst of wrong secrets")
	}
	if _, err := r.Join(pin("p"), secret); !errors.Is(err, ErrBadSecret) {
		t.Fatalf("closed token: %v", err)
	}
}

func TestNameTakenAndReplace(t *testing.T) {
	db := open(t)
	static := []config.Client{{Name: "mon", Role: "monitoring", Pin: pin("mon")}}
	r, _ := New(db, static, nil)

	join := func(name, p string, replace bool) error {
		s, _, err := r.CreateToken(name, signerv1.Role_ROLE_PROCESSING, time.Hour, replace)
		if err != nil {
			t.Fatal(err)
		}
		_, err = r.Join(pin(p), s)
		return err
	}
	if err := join("proc", "a", false); err != nil {
		t.Fatal(err)
	}
	if err := join("proc", "b", false); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("taken: %v", err)
	}
	if err := join("mon", "c", true); !errors.Is(err, ErrNameTaken) {
		t.Fatalf("config name can not be replaced: %v", err)
	}
	if err := join("proc", "b", true); err != nil {
		t.Fatal(err)
	}
	if _, ok := r.Lookup(pin("a")); ok {
		t.Fatal("replaced client still registered")
	}
	if c, ok := r.Lookup(pin("b")); !ok || c.Name != "proc" {
		t.Fatal("replacement not registered")
	}
}

func TestInvalidArguments(t *testing.T) {
	db := open(t)
	if _, err := New(db, []config.Client{{Name: "x", Role: "admin", Pin: pin("x")}}, nil); !errors.Is(err, ErrInvalid) {
		t.Fatalf("admin role: %v", err)
	}
	r, _ := New(db, nil, nil)
	for name, f := range map[string]func() error{
		"name with space": func() error { _, _, err := r.CreateToken("a b", 0, 0, false); return err },
		"admin role":      func() error { _, _, err := r.CreateToken("a", signerv1.Role_ROLE_ADMIN, 0, false); return err },
		"ttl too long":    func() error { _, _, err := r.CreateToken("a", 0, 25*time.Hour, false); return err },
		"ttl too short":   func() error { _, _, err := r.CreateToken("a", 0, time.Second, false); return err },
		"bad pin":         func() error { _, err := r.Remove("zz"); return err },
	} {
		if err := f(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
