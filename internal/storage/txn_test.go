package storage

import (
	"errors"
	"strconv"
	"sync"
	"testing"
)

func TestUpdateReadYourWrites(t *testing.T) {
	db, _ := openTest(t)
	if err := db.Set("keys/a", []byte("old")); err != nil {
		t.Fatal(err)
	}

	err := db.Update(func(tx *Txn) error {
		if err := tx.Set("keys/a", []byte("new")); err != nil {
			return err
		}
		if err := tx.Set("keys/b", []byte("b")); err != nil {
			return err
		}
		v, err := tx.Get("keys/a")
		if err != nil || string(v) != "new" {
			t.Errorf("tx sees %q, %v; want own write", v, err)
		}
		// Outside the transaction nothing is visible yet.
		if v, _ := db.Get("keys/a"); string(v) != "old" {
			t.Errorf("db sees %q before commit", v)
		}
		if err := tx.Delete("keys/a"); err != nil {
			return err
		}
		if _, err := tx.Get("keys/a"); !errors.Is(err, ErrNotFound) {
			t.Errorf("deleted key in tx: %v", err)
		}

		var keys []string
		if err := tx.Scan(PrefixKeys, func(k string, _ []byte) error {
			keys = append(keys, k)
			return nil
		}); err != nil {
			return err
		}
		if len(keys) != 1 || keys[0] != "keys/b" {
			t.Errorf("tx scan %v, want [keys/b]", keys)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	if _, err := db.Get("keys/a"); !errors.Is(err, ErrNotFound) {
		t.Errorf("keys/a after commit: %v", err)
	}
	if v, err := db.Get("keys/b"); err != nil || string(v) != "b" {
		t.Errorf("keys/b after commit: %q, %v", v, err)
	}
}

func TestUpdateRollbackOnError(t *testing.T) {
	db, _ := openTest(t)
	boom := errors.New("boom")

	var leaked *Txn
	err := db.Update(func(tx *Txn) error {
		leaked = tx
		if err := tx.Set("keys/a", []byte("x")); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("got %v, want boom", err)
	}
	if _, err := db.Get("keys/a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("write of a failed transaction is visible: %v", err)
	}
	if err := leaked.Set("keys/a", []byte("y")); !errors.Is(err, ErrTxnClosed) {
		t.Fatalf("use after Update: %v", err)
	}
}

// Concurrent read-modify-write increments must not lose updates.
func TestUpdateSerializable(t *testing.T) {
	db, _ := openTest(t)
	const workers, perWorker = 16, 25

	var wg sync.WaitGroup
	for range workers {
		wg.Go(func() {
			for range perWorker {
				err := db.Update(func(tx *Txn) error {
					n := 0
					v, err := tx.Get("policy/counter")
					switch {
					case errors.Is(err, ErrNotFound):
					case err != nil:
						return err
					default:
						if n, err = strconv.Atoi(string(v)); err != nil {
							return err
						}
					}
					return tx.Set("policy/counter", []byte(strconv.Itoa(n+1)))
				})
				if err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	// Plain writes to other keys interleave safely.
	for i := range 20 {
		if err := db.Set("keys/"+strconv.Itoa(i), nil); err != nil {
			t.Fatal(err)
		}
	}
	wg.Wait()

	v, err := db.Get("policy/counter")
	if err != nil {
		t.Fatal(err)
	}
	if got, want := string(v), strconv.Itoa(workers*perWorker); got != want {
		t.Fatalf("counter %s, want %s: lost updates", got, want)
	}
}

func TestUpdateEmptyIsNoop(t *testing.T) {
	db, _ := openTest(t)
	if err := db.Update(func(*Txn) error { return nil }); err != nil {
		t.Fatal(err)
	}
}
