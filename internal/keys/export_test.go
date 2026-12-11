package keys

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/vault"
)

const testPassword = "correct horse battery staple"

func TestExportMnemonic(t *testing.T) {
	e, ctx := newEnv(t), context.Background()
	k, err := e.svc.CreateKey(ctx, importReq("i1", "store-a", e.seal("store-a", abandon, "TREZOR")))
	if err != nil {
		t.Fatal(err)
	}
	other, err := e.svc.CreateKey(ctx, genReq("i2", "store-b"))
	if err != nil {
		t.Fatal(err)
	}

	// A wrong password does not use up the interval, but counts as a failed unlock.
	if _, err := e.svc.ExportMnemonic(ctx, k.KeyId, []byte("wrong but long password"), time.Hour); !errors.Is(err, vault.ErrWrongPassword) {
		t.Fatal(err)
	}
	if _, err := e.svc.ExportMnemonic(ctx, "nope", []byte(testPassword), time.Hour); !errors.Is(err, ErrNotFound) {
		t.Fatal(err)
	}

	ex, err := e.svc.ExportMnemonic(ctx, k.KeyId, []byte(testPassword), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if string(ex.Mnemonic) != abandon || string(ex.Passphrase) != "TREZOR" || ex.MasterFingerprint != k.MasterFingerprint {
		t.Fatal("wrong export")
	}
	ex.Wipe()

	// One export per interval for the whole signer, also for another key.
	if _, err := e.svc.ExportMnemonic(ctx, other.KeyId, []byte(testPassword), time.Hour); !errors.Is(err, ErrExportTooSoon) {
		t.Fatal(err)
	}
	e.clock.add(time.Hour)
	if _, err := e.svc.ExportMnemonic(ctx, other.KeyId, []byte(testPassword), time.Hour); err != nil {
		t.Fatal(err)
	}

	list, _, err := e.svc.ListKeys(0, "")
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(list, func(x *signerv1.KeyInfo) bool { return x.KeyId == k.KeyId })
	if i < 0 || list[i].ExportedAt == nil || list[i].OwnerRef != "store-a" || list[i].Origin != signerv1.KeyOrigin_KEY_ORIGIN_IMPORTED {
		t.Fatalf("list: %v", list)
	}

	e.clock.add(time.Hour)
	e.vault.Lock()
	if _, err := e.svc.ExportMnemonic(ctx, k.KeyId, []byte(testPassword), time.Hour); !errors.Is(err, vault.ErrLocked) {
		t.Fatal(err)
	}
	// ListKeys works while locked.
	if l, _, err := e.svc.ListKeys(0, ""); err != nil || len(l) != 2 {
		t.Fatal(l, err)
	}
}

func TestExportWrongPasswordCooldown(t *testing.T) {
	e, ctx := newEnv(t), context.Background()
	k, err := e.svc.CreateKey(ctx, genReq("i1", "store-a"))
	if err != nil {
		t.Fatal(err)
	}
	for range 3 { // MaxUnlockAttempts in newEnv
		if _, err := e.svc.ExportMnemonic(ctx, k.KeyId, []byte("wrong but long password"), time.Hour); !errors.Is(err, vault.ErrWrongPassword) {
			t.Fatal(err)
		}
	}
	// Even the right password is refused during the cooldown.
	if _, err := e.svc.ExportMnemonic(ctx, k.KeyId, []byte(testPassword), time.Hour); !errors.Is(err, vault.ErrCooldown) {
		t.Fatal(err)
	}
}

func TestListKeysPages(t *testing.T) {
	e, ctx := newEnv(t), context.Background()
	for _, id := range []string{"a", "b", "c", "d", "e"} {
		if _, err := e.svc.CreateKey(ctx, genReq(id, "store-"+id)); err != nil {
			t.Fatal(err)
		}
	}
	var all []string
	token := ""
	for pages := 0; ; pages++ {
		if pages > 5 {
			t.Fatal("too many pages")
		}
		list, next, err := e.svc.ListKeys(2, token)
		if err != nil || len(list) > 2 {
			t.Fatal(list, err)
		}
		for _, k := range list {
			all = append(all, k.KeyId)
		}
		if token = next; token == "" {
			break
		}
	}
	if len(all) != 5 || !slices.IsSorted(all) || len(slices.Compact(slices.Clone(all))) != 5 {
		t.Fatalf("keys: %v", all)
	}
}
