package storage

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dv-net/mx/logger"

	"github.com/dv-net/dv-signer/internal/audit/audittest"
)

func openTest(t *testing.T) (*DB, string) {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "db")
	db, err := Open(dir, 8, logger.ForTests(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db, dir
}

func TestSetGetDelete(t *testing.T) {
	db, dir := openTest(t)

	info, err := os.Stat(dir)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o700 {
		t.Errorf("dir mode %o, want 700", info.Mode().Perm())
	}

	if _, err := db.Get("a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("got %v, want ErrNotFound", err)
	}
	if err := db.Set("a", []byte("1")); err != nil {
		t.Fatal(err)
	}
	v, err := db.Get("a")
	if err != nil || string(v) != "1" {
		t.Fatalf("got %q, %v", v, err)
	}
	if err := db.Delete("a"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Get("a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("after delete: %v", err)
	}
}

func TestUpdateAndScan(t *testing.T) {
	db, _ := openTest(t)

	if err := db.Update(func(tx *Txn) error {
		for _, k := range []string{"keys/b", "keys/a", "keys0", "kex", "keys/c"} {
			if err := tx.Set(k, []byte(k)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	var got []string
	if err := db.Scan(PrefixKeys, func(k string, _ []byte) error {
		got = append(got, k)
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	want := []string{"keys/a", "keys/b", "keys/c"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("got %v, want %v", got, want)
		}
	}
}

func TestOpenRejectsBroadMode(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "db")
	if err := os.Mkdir(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, 8, logger.ForTests(t)); err == nil {
		t.Fatal("expected error for mode 0755")
	}
}

func TestSecondOpenFails(t *testing.T) {
	_, dir := openTest(t)
	if db2, err := Open(dir, 8, logger.ForTests(t)); err == nil {
		_ = db2.Close()
		t.Fatal("second open of a locked database must fail")
	}
}

func TestCheckpoint(t *testing.T) {
	db, _ := openTest(t)
	if err := db.Set("keys/x", []byte("v")); err != nil {
		t.Fatal(err)
	}

	cp := filepath.Join(t.TempDir(), "cp")
	if err := db.Checkpoint(cp); err != nil {
		t.Fatal(err)
	}
	copyDB, err := Open(cp, 8, logger.ForTests(t))
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = copyDB.Close() }()
	v, err := copyDB.Get("keys/x")
	if err != nil || string(v) != "v" {
		t.Fatalf("checkpoint copy: %q, %v", v, err)
	}
}

func TestPrefixUpperBound(t *testing.T) {
	if got := string(prefixUpperBound([]byte("keys/"))); got != "keys0" {
		t.Errorf("got %q", got)
	}
	if got := prefixUpperBound([]byte{0xff, 0xff}); got != nil {
		t.Errorf("got %v, want nil", got)
	}
}

func TestPebbleLogsGoToLogger(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "db")
	log, buf := audittest.CaptureLogger()
	db, err := Open(dir, 8, log)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = db.Close() }()

	out := string(buf.Bytes())
	if !strings.Contains(out, `"component":"pebble"`) || !strings.Contains(out, "WALs") {
		t.Fatalf("no pebble messages in the log: %s", out)
	}
	if !strings.Contains(out, `"level":"debug"`) || strings.Contains(out, `"level":"info"`) {
		t.Fatalf("pebble info messages must be debug: %s", out)
	}
}
