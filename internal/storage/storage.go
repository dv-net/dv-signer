// Package storage is the Pebble key-value store of the signer.
//
// Every write is synced (pebble.Sync): an address may be issued right after a
// key is created, so losing the write on power failure would lose funds.
// Pebble does not encrypt data; secrets are sealed by the vault before they get here,
// and record keys are opaque (random key ids, not owner ids or addresses).
package storage

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"

	"github.com/cockroachdb/pebble/v2"
	"github.com/dv-net/mx/logger"
)

const (
	KeyVaultHeader  = "meta/vault"       // vault header: KDF params, salt, wrapped DEK and identity key
	KeyUnlockState  = "meta/unlock"      // failed unlock attempts and cooldown, survives restarts
	PrefixKeys      = "keys/"            // keys/<key_id> -> key record with sealed {mnemonic, passphrase}
	PrefixFingerIdx = "idx/fp/"          // idx/fp/<hmac(seed)> -> key_id (import dedup)
	PrefixPolicy    = "policy/"          // policy/<key_id>/cold/<chain> -> cold list version
	PrefixTOTP      = "totp/"            // totp/<key_id> -> sealed TOTP secret, counters
	PrefixApproval  = "approval/"        // approval/<key_id>/<request_id> -> approved withdrawal
	PrefixProcWal   = "processing/"      // processing/<key_id>/<chain>[/<evm_chain_id>] -> sequence
	PrefixIdem      = "idem/"            // idem/<idempotency_key> -> CreateKey result reference
	PrefixImportKey = "importkey/"       // importkey/<id> -> HPKE import key (private part sealed)
	PrefixMigrated  = "migrated/"        // migrated/<processing owner id> -> import result (public data)
	PrefixRefund    = "refund/"          // refund/<key_id>/last -> unix time; refund/<key_id>/r/<request_id> -> binding
	PrefixClients   = "clients/"         // clients/<pin> -> joined TCP client: name, role (public data)
	KeyLastExport   = "meta/last_export" // time of the last ExportMnemonic (vault.export_interval)
	KeyAuditSeq     = "meta/audit_seq"   // last audit sequence number (entries go to the log)
)

var ErrNotFound = errors.New("storage: not found")

// dirMode is the only allowed mode of the database directory.
const dirMode fs.FileMode = 0o700

// DB is an open Pebble database. Safe for concurrent use.
type DB struct {
	db    *pebble.DB
	cache *pebble.Cache

	// writeMu serializes every write: Set, Delete and Update. Together with the
	// directory lock (one process) this makes Update serializable.
	writeMu sync.Mutex
}

// Open opens (or creates) the database at path. The directory must be owned
// by the current user and have mode 0700; a broader mode is an error, not a warning.
// Pebble locks the directory, so a second signer process can not open it. Pebble's own messages go to log.
func Open(path string, cacheSizeMB int64, log logger.Logger) (*DB, error) {
	if err := ensureDir(path); err != nil {
		return nil, err
	}

	cache := pebble.NewCache(cacheSizeMB << 20)
	db, err := pebble.Open(path, pebbleOptions(cache, log))
	if err != nil {
		cache.Unref()
		return nil, fmt.Errorf("open pebble: %w", err)
	}

	return &DB{db: db, cache: cache}, nil
}

func ensureDir(path string) error {
	info, err := os.Stat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if err := os.MkdirAll(path, dirMode); err != nil {
			return fmt.Errorf("create storage dir: %w", err)
		}
		// MkdirAll applies umask; enforce the exact mode.
		return os.Chmod(path, dirMode)
	case err != nil:
		return fmt.Errorf("stat storage dir: %w", err)
	case !info.IsDir():
		return fmt.Errorf("storage path %s is not a directory", path)
	case info.Mode().Perm() != dirMode:
		return fmt.Errorf("storage dir %s has mode %o, must be %o", path, info.Mode().Perm(), dirMode)
	}
	return nil
}

// Close closes the database.
func (d *DB) Close() error {
	err := d.db.Close()
	d.cache.Unref()
	return err
}

// Get returns a copy of the value, or ErrNotFound.
func (d *DB) Get(key string) ([]byte, error) {
	v, closer, err := d.db.Get([]byte(key))
	if errors.Is(err, pebble.ErrNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("get: %w", err)
	}
	defer func() { _ = closer.Close() }()

	out := make([]byte, len(v))
	copy(out, v)
	return out, nil
}

// Set writes the value with fsync.
func (d *DB) Set(key string, value []byte) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	if err := d.db.Set([]byte(key), value, pebble.Sync); err != nil {
		return fmt.Errorf("set: %w", err)
	}
	return nil
}

// Delete removes the key with fsync.
func (d *DB) Delete(key string) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()
	if err := d.db.Delete([]byte(key), pebble.Sync); err != nil {
		return fmt.Errorf("delete: %w", err)
	}
	return nil
}

// Scan calls fn for every key with the prefix, in key order. Key and value are
// only valid during the call. Stops at the first error from fn.
func (d *DB) Scan(prefix string, fn func(key string, value []byte) error) error {
	return scan(d.db, prefix, fn)
}

type iterable interface {
	NewIter(o *pebble.IterOptions) (*pebble.Iterator, error)
}

func scan(r iterable, prefix string, fn func(key string, value []byte) error) error {
	upper := prefixUpperBound([]byte(prefix))
	it, err := r.NewIter(&pebble.IterOptions{LowerBound: []byte(prefix), UpperBound: upper})
	if err != nil {
		return fmt.Errorf("iter: %w", err)
	}
	defer func() { _ = it.Close() }()

	for it.First(); it.Valid(); it.Next() {
		if err := fn(string(it.Key()), it.Value()); err != nil {
			return err
		}
	}
	return it.Error()
}

// Checkpoint writes a consistent copy of the database into dir, which must not
// exist yet. The copy holds the same encrypted data as the live database.
func (d *DB) Checkpoint(dir string) error {
	if err := d.db.Checkpoint(dir, pebble.WithFlushedWAL()); err != nil {
		return fmt.Errorf("checkpoint: %w", err)
	}
	return os.Chmod(dir, dirMode)
}

// Compact flushes memtables and rewrites every table, so overwritten and
// deleted values (e.g. an old vault header with the DEK wrapped under an old
// password) disappear from the database files. Files already freed on disk,
// SSD remapped blocks and old backups are out of reach.
func (d *DB) Compact() error {
	if err := d.db.Flush(); err != nil {
		return fmt.Errorf("flush: %w", err)
	}
	if err := d.db.Compact(context.Background(), []byte{0x00}, []byte{0xff}, true); err != nil {
		return fmt.Errorf("compact: %w", err)
	}
	return nil
}

func prefixUpperBound(prefix []byte) []byte {
	end := make([]byte, len(prefix))
	copy(end, prefix)
	for i := len(end) - 1; i >= 0; i-- {
		end[i]++
		if end[i] != 0 {
			return end[:i+1]
		}
	}
	return nil // prefix is all 0xff: no upper bound
}
