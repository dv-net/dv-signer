//go:build linux

// Package hardening applies process protections. They are always on and not
// configurable (see CLAUDE.md): a core dump or ptrace by another process of the
// same user would expose DEK, identity key and seeds held in memory.
//
// None of this protects against root on the host (docs/PLAN.md §2).
package hardening

import (
	"fmt"

	"golang.org/x/sys/unix"
)

// Apply disables core dumps and makes the process non-dumpable, which also
// blocks ptrace attach and /proc/<pid>/mem reads by non-root processes of the
// same user. Call it first thing in main, before any secret is loaded.
func Apply() error {
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{Cur: 0, Max: 0}); err != nil {
		return fmt.Errorf("setrlimit RLIMIT_CORE: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return fmt.Errorf("prctl PR_SET_DUMPABLE: %w", err)
	}
	return nil
}

// Check reports whether protections are in effect.
func Check() error {
	var rl unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_CORE, &rl); err != nil {
		return fmt.Errorf("getrlimit RLIMIT_CORE: %w", err)
	}
	if rl.Cur != 0 || rl.Max != 0 {
		return fmt.Errorf("RLIMIT_CORE is %d/%d, want 0/0", rl.Cur, rl.Max)
	}
	d, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	if err != nil {
		return fmt.Errorf("prctl PR_GET_DUMPABLE: %w", err)
	}
	if d != 0 {
		return fmt.Errorf("process is dumpable (%d)", d)
	}
	return nil
}
