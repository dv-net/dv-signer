package storage

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// After Compact, an overwritten value must leave every file of the database,
// including the WAL (no recycling) and compacted tables (wiped before delete).
func TestCompactRemovesOverwrittenValues(t *testing.T) {
	db, dir := openTest(t)
	old := []byte("OLD-WRAPPED-DEK-0123456789")
	if err := db.Set(KeyVaultHeader, old); err != nil {
		t.Fatal(err)
	}
	if !dirHas(t, dir, old) {
		t.Fatal("test is not sensitive: the value is not in the files right after the write")
	}
	if err := db.Set(KeyVaultHeader, []byte("new header")); err != nil {
		t.Fatal(err)
	}
	if err := db.Compact(); err != nil {
		t.Fatal(err)
	}

	// Obsolete files are cleaned in the background: give it a moment.
	deadline := time.Now().Add(3 * time.Second)
	for dirHas(t, dir, old) {
		if time.Now().After(deadline) {
			t.Fatal("the overwritten value is still in the database files")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if _, err := os.Stat(filepath.Join(dir, archiveDir)); !os.IsNotExist(err) {
		t.Fatalf("archive dir must never be created: %v", err)
	}
	if v, err := db.Get(KeyVaultHeader); err != nil || string(v) != "new header" {
		t.Fatalf("current value: %q %v", v, err)
	}
}

func TestWipeAndRemove(t *testing.T) {
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, bytes.Repeat([]byte{0xaa}, 200_000), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := wipeAndRemove(p); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(p); !os.IsNotExist(err) {
		t.Fatalf("file still exists: %v", err)
	}
	if err := wipeAndRemove(p); err != nil {
		t.Fatalf("missing file must not be an error: %v", err)
	}
}

func dirHas(t *testing.T, dir string, needle []byte) bool {
	t.Helper()
	var found bool
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if data, err := os.ReadFile(p); err == nil && bytes.Contains(data, needle) {
			found = true
		}
		return nil
	})
	return found
}
