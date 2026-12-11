//go:build linux

package hardening

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRefuseRoot(t *testing.T) {
	if err := refuseRoot(0); !errors.Is(err, ErrRunningAsRoot) {
		t.Fatalf("uid 0: %v", err)
	}
	if err := refuseRoot(1000); err != nil {
		t.Fatalf("uid 1000: %v", err)
	}
}

func TestCheckFiles(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root can write anything: permission checks are meaningless here")
	}
	dir := t.TempDir()
	cfg := filepath.Join(dir, "config.yaml")
	key := filepath.Join(dir, "server.key")
	for _, p := range []string{cfg, key} {
		if err := os.WriteFile(p, []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	got := CheckFiles(FileSpec{ReadOnly: []string{cfg, key, filepath.Join(dir, "missing")}, Secret: []string{key}})
	joined := strings.Join(got, "\n")
	for _, want := range []string{cfg + " is writable", key + " is writable", "directory " + dir + " is writable", key + " is accessible by other users"} {
		if !strings.Contains(joined, want) {
			t.Errorf("missing problem %q in:\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "missing") {
		t.Error("missing files must be skipped")
	}

	// Read-only files in a read-only directory, key not readable by others: clean.
	for _, p := range []string{cfg, key} {
		if err := os.Chmod(p, 0o440); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Chmod(dir, 0o550); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	if got := CheckFiles(FileSpec{ReadOnly: []string{cfg, key}, Secret: []string{key}}); len(got) != 0 {
		t.Fatalf("expected no problems, got:\n%s", strings.Join(got, "\n"))
	}
}
