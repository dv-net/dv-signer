package hardening

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// ErrRunningAsRoot: the signer must run as a dedicated unprivileged user.
var ErrRunningAsRoot = errors.New("dv-signer must not run as root: run it as a dedicated user (see artifacts/dv-signer.service)")

// RefuseRoot fails when the effective uid is 0. A bug in the signer's parsers
// must not give root on the host. Always on.
func RefuseRoot() error { return refuseRoot(os.Geteuid()) }

func refuseRoot(euid int) error {
	if euid == 0 {
		return ErrRunningAsRoot
	}
	return nil
}

// FileSpec lists files whose permissions are checked at start.
type FileSpec struct {
	// ReadOnly must not be writable by this process, nor their directories
	// (a writable directory allows replacing the file): binary, config, certificates.
	ReadOnly []string
	// Secret files must not be readable or writable by "other" (TLS private key).
	Secret []string
}

// CheckFiles returns every permission problem found, one message per problem.
// Missing paths are skipped (config loading already failed on them).
func CheckFiles(spec FileSpec) []string {
	var problems []string
	seenDir := map[string]bool{}

	for _, p := range spec.ReadOnly {
		abs, err := filepath.Abs(p)
		if err != nil {
			continue
		}
		if real, err := filepath.EvalSymlinks(abs); err == nil {
			abs = real
		}
		if _, err := os.Stat(abs); errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if writable(abs) {
			problems = append(problems, fmt.Sprintf("%s is writable by the signer user: make it owned by root and read-only", abs))
		}
		if dir := filepath.Dir(abs); !seenDir[dir] {
			seenDir[dir] = true
			if writable(dir) {
				problems = append(problems, fmt.Sprintf("directory %s is writable by the signer user: files in it can be replaced", dir))
			}
		}
	}

	for _, p := range spec.Secret {
		info, err := os.Stat(p)
		if err != nil {
			continue
		}
		if info.Mode().Perm()&0o007 != 0 {
			problems = append(problems, fmt.Sprintf("%s is accessible by other users (mode %o): use 0640 or 0600", p, info.Mode().Perm()))
		}
	}
	return problems
}

func writable(path string) bool { return unix.Access(path, unix.W_OK) == nil }
