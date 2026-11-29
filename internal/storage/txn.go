package storage

import (
	"errors"
	"fmt"

	"github.com/cockroachdb/pebble/v2"
)

var ErrTxnClosed = errors.New("storage: transaction used after Update returned")

// Txn is a read-modify-write transaction passed to Update. Reads see the
// database plus the transaction's own uncommitted writes.
type Txn struct {
	b      *pebble.Batch
	closed bool
}

// Update runs fn in a serializable transaction and commits its writes
// atomically with fsync. If fn returns an error, nothing is written.
//
// Serializable because every write in the process (Set, Delete, Update) holds
// one mutex and Pebble's directory lock keeps other processes out. Reads
// outside Update (Get, Scan) do not take the mutex and never block.
//
// fn runs under that mutex: keep it short (no network, no Argon2), do not call
// Update, Set or Delete from it (deadlock), and do not keep tx after return.
func (d *DB) Update(fn func(tx *Txn) error) error {
	d.writeMu.Lock()
	defer d.writeMu.Unlock()

	b := d.db.NewIndexedBatch()
	defer func() { _ = b.Close() }()

	tx := &Txn{b: b}
	err := fn(tx)
	tx.closed = true
	if err != nil {
		return err
	}
	if b.Empty() {
		return nil
	}
	if err := b.Commit(pebble.Sync); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// Get returns a copy of the value as seen by the transaction, or ErrNotFound.
func (t *Txn) Get(key string) ([]byte, error) {
	if t.closed {
		return nil, ErrTxnClosed
	}
	v, closer, err := t.b.Get([]byte(key))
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

// Set stages a write.
func (t *Txn) Set(key string, value []byte) error {
	if t.closed {
		return ErrTxnClosed
	}
	return t.b.Set([]byte(key), value, nil)
}

// Delete stages a deletion.
func (t *Txn) Delete(key string) error {
	if t.closed {
		return ErrTxnClosed
	}
	return t.b.Delete([]byte(key), nil)
}

// Scan iterates keys with the prefix as seen by the transaction.
func (t *Txn) Scan(prefix string, fn func(key string, value []byte) error) error {
	if t.closed {
		return ErrTxnClosed
	}
	return scan(t.b, prefix, fn)
}
