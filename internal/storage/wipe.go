package storage

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/cockroachdb/pebble/v2"
	"github.com/cockroachdb/pebble/v2/vfs"
	"github.com/dv-net/mx/logger"
)

// Obsolete Pebble files (old WAL segments, compacted tables, old manifests)
// can hold values that were overwritten on purpose, e.g. the vault header
// with the DEK wrapped under an old password. By default Pebble deletes them,
// and it keeps old WAL files for reuse ("recycling"): a recycled WAL still
// contains its old records until they are overwritten.
//
// The signer instead uses pebble.ArchiveCleaner, which turns WAL recycling
// off, with a filesystem wrapper that turns the cleaner's "move into
// archive/" into "overwrite with zeros, fsync, delete". No archive directory
// is ever created.
//
// This removes the data from the files Pebble manages. It can not reach
// SSD-remapped blocks, filesystem journals or snapshots, or backups.

const archiveDir = "archive"

func pebbleOptions(cache *pebble.Cache, log logger.Logger) *pebble.Options {
	return &pebble.Options{
		Cache:   cache,
		FS:      wipeFS{FS: vfs.Default},
		Cleaner: pebble.ArchiveCleaner{},
		Logger:  pebbleLogger{log: log},
	}
}

type wipeFS struct{ vfs.FS }

func (w wipeFS) MkdirAll(dir string, perm os.FileMode) error {
	if w.PathBase(dir) == archiveDir {
		return nil // ArchiveCleaner prepares its target; we never move files there
	}
	return w.FS.MkdirAll(dir, perm)
}

func (w wipeFS) Rename(oldname, newname string) error {
	if w.PathBase(w.PathDir(newname)) == archiveDir {
		return wipeAndRemove(oldname)
	}
	return w.FS.Rename(oldname, newname)
}

// wipeAndRemove overwrites a file with zeros, syncs it and deletes it.
func wipeAndRemove(path string) error {
	f, err := os.OpenFile(path, os.O_WRONLY, 0)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("wipe %s: %w", path, err)
	}
	info, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return fmt.Errorf("wipe %s: %w", path, err)
	}
	zeros := make([]byte, 64<<10)
	for left := info.Size(); left > 0; {
		n := int64(len(zeros))
		if left < n {
			n = left
		}
		if _, err := f.Write(zeros[:n]); err != nil {
			_ = f.Close()
			return fmt.Errorf("wipe %s: %w", path, err)
		}
		left -= n
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("wipe %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("wipe %s: %w", path, err)
	}
	return os.Remove(path)
}
