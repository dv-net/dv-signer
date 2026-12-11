package keys

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hpke"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/dv-net/mx/logger"
	"google.golang.org/protobuf/proto"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/derive"
	"github.com/dv-net/dv-signer/internal/storage"
	"github.com/dv-net/dv-signer/internal/vault"
	"github.com/dv-net/dv-signer/pkg/attest"
)

const abandon = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about"

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }

func (c *clock) add(d time.Duration) { c.mu.Lock(); defer c.mu.Unlock(); c.t = c.t.Add(d) }

type env struct {
	t     *testing.T
	db    *storage.DB
	vault *vault.Vault
	svc   *Service
	clock *clock
	ident ed25519.PublicKey
}

func newEnv(t *testing.T) *env {
	t.Helper()
	db, err := storage.Open(filepath.Join(t.TempDir(), "db"), 8, logger.ForTests(t))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	c := &clock{t: time.Unix(1_800_000_000, 0)}
	v, err := vault.New(db, vault.Options{
		InitParams:        vault.Params{MemoryKiB: 8 * 1024, Time: 1, Threads: 1},
		MaxUnlockAttempts: 3, UnlockCooldown: time.Minute, Now: c.now,
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.Init([]byte("correct horse battery staple")); err != nil {
		t.Fatal(err)
	}
	ident, _ := v.IdentityPublic()

	svc := New(db, v, logger.ForTests(t), Options{
		Networks: Networks{Enabled: []string{"btc", "ltc", "bch", "doge", "evm", "tron", "ton"}, EVMChainIDs: []uint64{1, 56}},
		Now:      c.now,
	})
	return &env{t: t, db: db, vault: v, svc: svc, clock: c, ident: ident}
}

func genReq(idem, owner string) *signerv1.CreateKeyRequest {
	return &signerv1.CreateKeyRequest{
		IdempotencyKey: idem,
		OwnerRef:       owner,
		Source:         &signerv1.CreateKeyRequest_Generate{Generate: &signerv1.GenerateKey{}},
	}
}

// seal plays the browser: verify the import key, seal the payload for ownerRef.
func (e *env) seal(ownerRef, mnemonic, passphrase string) *signerv1.ImportKey {
	e.t.Helper()
	ik, err := e.svc.GetImportKey(context.Background())
	if err != nil {
		e.t.Fatal(err)
	}
	var pk [32]byte
	copy(pk[:], ik.PublicKey)
	msg, _ := attest.ImportKey{ID: ik.ImportKeyId, PublicKey: pk, ExpiresAt: ik.ExpiresAt.AsTime().Unix()}.Message()
	if err := attest.Verify(e.ident, msg, ik.Signature); err != nil {
		e.t.Fatalf("import key signature: %v", err)
	}
	if ik.IdentityFingerprint != attest.Fingerprint(e.ident) {
		e.t.Fatal("identity fingerprint mismatch")
	}

	pub, err := ecdh.X25519().NewPublicKey(ik.PublicKey)
	if err != nil {
		e.t.Fatal(err)
	}
	hpub, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		e.t.Fatal(err)
	}
	enc, sender, err := hpke.NewSender(hpub, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), []byte("dv-signer/import/v1"))
	if err != nil {
		e.t.Fatal(err)
	}
	pt, _ := proto.Marshal(&signerv1.ImportPayload{Mnemonic: []byte(mnemonic), Passphrase: []byte(passphrase)})
	ct, err := sender.Seal(ImportAAD(ik.ImportKeyId, ownerRef), pt)
	if err != nil {
		e.t.Fatal(err)
	}
	return &signerv1.ImportKey{ImportKeyId: ik.ImportKeyId, EncapsulatedKey: enc, SealedBlob: ct}
}

func importReq(idem, owner string, ik *signerv1.ImportKey) *signerv1.CreateKeyRequest {
	return &signerv1.CreateKeyRequest{
		IdempotencyKey: idem,
		OwnerRef:       owner,
		Source:         &signerv1.CreateKeyRequest_ImportKey{ImportKey: ik},
	}
}

// checkAccountKeys: signatures verify, and addresses from the account keys
// equal addresses derived from the seed.
func (e *env) checkAccountKeys(keyID string, acc []*signerv1.AccountPublicKey, seed []byte) {
	e.t.Helper()
	// btc 4 + ltc 4 + bch + doge + evm + tron; TON has none
	if len(acc) != 12 {
		e.t.Fatalf("%d account keys, want 12", len(acc))
	}
	for _, a := range acc {
		var pub [33]byte
		var cc [32]byte
		copy(pub[:], a.PublicKey)
		copy(cc[:], a.ChainCode)
		msg, err := attest.AccountPublicKey{
			KeyID: a.KeyId, Chain: uint32(a.Chain), AddressType: uint32(a.AddressType),
			Path: a.Path, PublicKey: pub, ChainCode: cc,
		}.Message()
		if err != nil {
			e.t.Fatal(err)
		}
		if a.KeyId != keyID {
			e.t.Fatalf("account key of %s carries key id %s", keyID, a.KeyId)
		}
		if err := attest.Verify(e.ident, msg, a.Signature); err != nil {
			e.t.Fatalf("%s %s: %v", a.Chain, a.AddressType, err)
		}

		p, err := e.svc.opts.Networks.path(a.Chain, a.AddressType)
		if err != nil {
			e.t.Fatal(err)
		}
		for _, seq := range []uint32{0, 7} {
			addr, _, err := derive.AddressFromAccount(derive.AccountPublicKey{Path: a.Path, PublicKey: pub, ChainCode: cc}, p, seq)
			if err != nil {
				e.t.Fatal(err)
			}
			if seed != nil {
				k, err := derive.DeriveKey(seed, p, seq)
				if err != nil {
					e.t.Fatal(err)
				}
				if k.Address != addr {
					e.t.Fatalf("%s %s seq %d: xpub %s, seed %s", a.Chain, a.AddressType, seq, addr, k.Address)
				}
			}
		}
	}
}

func TestGenerate(t *testing.T) {
	e := newEnv(t)
	resp, err := e.svc.CreateKey(context.Background(), genReq("idem-1", "store-1"))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Origin != signerv1.KeyOrigin_KEY_ORIGIN_GENERATED || len(resp.MasterFingerprint) != 8 || len(resp.KeyId) != 32 {
		t.Fatalf("response %+v", resp)
	}

	// The stored mnemonic is a valid 24-word mnemonic and matches the response.
	rec, err := e.svc.loadKey(resp.KeyId)
	if err != nil {
		t.Fatal(err)
	}
	m, p, wipe, err := e.vault.OpenMnemonic(resp.KeyId, rec.Sealed)
	if err != nil {
		t.Fatal(err)
	}
	if n := len(bytes.Fields(m)); n != 24 || len(p) != 0 {
		t.Fatalf("generated %d words, passphrase %d bytes", n, len(p))
	}
	seed, _ := derive.Seed(m, p)
	wipe()
	if fp, _ := derive.MasterFingerprint(seed); fp != resp.MasterFingerprint {
		t.Fatalf("fingerprint %s, want %s", resp.MasterFingerprint, fp)
	}
	e.checkAccountKeys(resp.KeyId, resp.AccountPublicKeys, seed)

	r12, err := e.svc.CreateKey(context.Background(), &signerv1.CreateKeyRequest{
		IdempotencyKey: "idem-12", OwnerRef: "store-2",
		Source: &signerv1.CreateKeyRequest_Generate{Generate: &signerv1.GenerateKey{WordCount: 12}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if r12.KeyId == resp.KeyId {
		t.Fatal("two generated keys share an id")
	}

	_, err = e.svc.CreateKey(context.Background(), &signerv1.CreateKeyRequest{
		IdempotencyKey: "idem-15", OwnerRef: "store-3",
		Source: &signerv1.CreateKeyRequest_Generate{Generate: &signerv1.GenerateKey{WordCount: 15}},
	})
	if !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("word_count 15: %v", err)
	}
}

func TestIdempotency(t *testing.T) {
	e := newEnv(t)
	first, err := e.svc.CreateKey(context.Background(), genReq("idem", "store"))
	if err != nil {
		t.Fatal(err)
	}
	again, err := e.svc.CreateKey(context.Background(), genReq("idem", "store"))
	if err != nil || again.KeyId != first.KeyId || again.MasterFingerprint != first.MasterFingerprint {
		t.Fatalf("retry: %+v, %v", again, err)
	}
	if _, err := e.svc.CreateKey(context.Background(), genReq("idem", "other-store")); !errors.Is(err, ErrInvalidArgument) {
		t.Fatalf("same idempotency key, other owner: %v", err)
	}

	// Concurrent retries create exactly one key.
	var (
		wg  sync.WaitGroup
		mu  sync.Mutex
		ids = map[string]bool{}
	)
	for range 8 {
		wg.Go(func() {
			r, err := e.svc.CreateKey(context.Background(), genReq("concurrent", "store-c"))
			if err != nil {
				t.Error(err)
				return
			}
			mu.Lock()
			ids[r.KeyId] = true
			mu.Unlock()
		})
	}
	wg.Wait()
	if len(ids) != 1 {
		t.Fatalf("concurrent retries created %d keys", len(ids))
	}
	var n int
	_ = e.db.Scan(storage.PrefixKeys, func(string, []byte) error { n++; return nil })
	if n != 2 {
		t.Fatalf("%d key records, want 2 (orphans from lost races must not be stored)", n)
	}
}

func TestImport(t *testing.T) {
	e := newEnv(t)
	ik := e.seal("store-a", "  Abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ABOUT ", "")
	resp, err := e.svc.CreateKey(context.Background(), importReq("i1", "store-a", ik))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Origin != signerv1.KeyOrigin_KEY_ORIGIN_IMPORTED || resp.MasterFingerprint != "73c5da0a" {
		t.Fatalf("response %+v", resp)
	}
	seed, _ := derive.Seed([]byte(abandon), nil)
	e.checkAccountKeys(resp.KeyId, resp.AccountPublicKeys, seed)

	// Stored normalized: the seed of the stored bytes is the seed of the clean mnemonic.
	rec, _ := e.svc.loadKey(resp.KeyId)
	m, _, wipe, err := e.vault.OpenMnemonic(resp.KeyId, rec.Sealed)
	if err != nil || string(m) != abandon {
		t.Fatalf("stored mnemonic not normalized: %v", err)
	}
	wipe()

	// With a passphrase it is another wallet: not a duplicate.
	ik2 := e.seal("store-b", abandon, "TREZOR")
	r2, err := e.svc.CreateKey(context.Background(), importReq("i2", "store-b", ik2))
	if err != nil {
		t.Fatal(err)
	}
	if r2.MasterFingerprint == resp.MasterFingerprint {
		t.Fatal("passphrase must change the wallet")
	}
}

// Every import failure looks the same to the caller.
func TestImportFailuresAreIndistinguishable(t *testing.T) {
	e := newEnv(t)
	if _, err := e.svc.CreateKey(context.Background(), importReq("first", "store-a", e.seal("store-a", abandon, ""))); err != nil {
		t.Fatal(err)
	}

	tampered := e.seal("store-x", abandon, "")
	tampered.SealedBlob[len(tampered.SealedBlob)-1] ^= 1

	badMnemonic := e.seal("store-y", "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon", "")

	cases := map[string]*signerv1.CreateKeyRequest{
		"blob sealed for another owner": importReq("c1", "attacker", e.seal("store-victim", "legal winner thank year wave sausage worth useful legal winner thank yellow", "")),
		"tampered blob":                 importReq("c2", "store-x", tampered),
		"invalid mnemonic":              importReq("c3", "store-y", badMnemonic),
		"mnemonic already in use":       importReq("c4", "store-z", e.seal("store-z", abandon, "")),
	}
	for name, req := range cases {
		_, err := e.svc.CreateKey(context.Background(), req)
		if !errors.Is(err, ErrImportFailed) || err.Error() != ErrImportFailed.Error() {
			t.Errorf("%s: got %v, want exactly ErrImportFailed", name, err)
		}
	}
}

func TestImportKeyRotationAndExpiry(t *testing.T) {
	e := newEnv(t)
	k1, err := e.svc.GetImportKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	same, _ := e.svc.GetImportKey(context.Background())
	if same.ImportKeyId != k1.ImportKeyId {
		t.Fatal("import key must be reused while more than half of the TTL is left")
	}

	sealedForK1 := e.seal("store-a", abandon, "")

	e.clock.add(13 * time.Hour)
	k2, _ := e.svc.GetImportKey(context.Background())
	if k2.ImportKeyId == k1.ImportKeyId {
		t.Fatal("import key must rotate after half of the TTL")
	}
	// A blob sealed to the old key is still accepted until it expires.
	if _, err := e.svc.CreateKey(context.Background(), importReq("i1", "store-a", sealedForK1)); err != nil {
		t.Fatalf("old, unexpired import key: %v", err)
	}

	late := e.seal("store-b", "legal winner thank year wave sausage worth useful legal winner thank yellow", "")
	late.ImportKeyId = k1.ImportKeyId
	e.clock.add(12 * time.Hour) // k1 expired
	if _, err := e.svc.CreateKey(context.Background(), importReq("i2", "store-b", late)); !errors.Is(err, ErrImportKeyExpired) {
		t.Fatalf("expired import key: %v", err)
	}
	if _, err := e.svc.GetImportKey(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.db.Get(storage.PrefixImportKey + k1.ImportKeyId); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("expired import key must be deleted: %v", err)
	}
}

func TestLockedVault(t *testing.T) {
	e := newEnv(t)
	resp, err := e.svc.CreateKey(context.Background(), genReq("idem", "store"))
	if err != nil {
		t.Fatal(err)
	}
	e.vault.Lock()

	if _, err := e.svc.CreateKey(context.Background(), genReq("idem-2", "store-2")); !errors.Is(err, vault.ErrLocked) {
		t.Fatalf("create while locked: %v", err)
	}
	acc, err := e.svc.GetAccountPublicKeys(resp.KeyId)
	if err != nil || len(acc) != 12 {
		t.Fatalf("account keys must be served while locked: %d, %v", len(acc), err)
	}
	_, err = e.svc.DeriveAddresses(context.Background(), resp.KeyId, []*signerv1.Derivation{{Chain: signerv1.Chain_CHAIN_TON}})
	if !errors.Is(err, vault.ErrLocked) {
		t.Fatalf("derive while locked: %v", err)
	}
}

func TestDeriveAddresses(t *testing.T) {
	e := newEnv(t)
	resp, err := e.svc.CreateKey(context.Background(), importReq("i", "store", e.seal("store", abandon, "")))
	if err != nil {
		t.Fatal(err)
	}
	got, err := e.svc.DeriveAddresses(context.Background(), resp.KeyId, []*signerv1.Derivation{
		{Chain: signerv1.Chain_CHAIN_TON, Sequence: 0},
		{Chain: signerv1.Chain_CHAIN_BITCOIN, AddressType: signerv1.AddressType_ADDRESS_TYPE_P2WPKH, Sequence: 0},
		{Chain: signerv1.Chain_CHAIN_EVM, Sequence: 0},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{
		"UQBHyu-oZVDHRYQ1-rKlGqpHy5yAqanPBirEQNMNOmfHLtaT", // golden vectors (walletsdk)
		"bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu",
		"0x9858effd232b4033e47d90003d41ec34ecaeda94",
	}
	for i, w := range want {
		if got[i].Address != w {
			t.Errorf("%d: %s, want %s", i, got[i].Address, w)
		}
	}

	bad := map[string][]*signerv1.Derivation{
		"empty":             {},
		"TON with type":     {{Chain: signerv1.Chain_CHAIN_TON, AddressType: signerv1.AddressType_ADDRESS_TYPE_P2PKH}},
		"EVM with BTC type": {{Chain: signerv1.Chain_CHAIN_EVM, AddressType: signerv1.AddressType_ADDRESS_TYPE_P2WPKH}},
		"BTC without type":  {{Chain: signerv1.Chain_CHAIN_BITCOIN}},
		"hardened sequence": {{Chain: signerv1.Chain_CHAIN_EVM, Sequence: 1 << 31}},
		"unspecified chain": {{}},
	}
	for name, ds := range bad {
		if _, err := e.svc.DeriveAddresses(context.Background(), resp.KeyId, ds); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := e.svc.DeriveAddresses(context.Background(), "nope", []*signerv1.Derivation{{Chain: signerv1.Chain_CHAIN_EVM}}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown key: %v", err)
	}
}

func TestProcessingWallets(t *testing.T) {
	e := newEnv(t)
	req := genReq("idem", "store")
	req.ProcessingWallets = []*signerv1.ProcessingWalletBinding{
		{Chain: signerv1.Chain_CHAIN_BITCOIN, Sequence: 0},
		{Chain: signerv1.Chain_CHAIN_EVM, EvmChainId: 1, Sequence: 0},
	}
	resp, err := e.svc.CreateKey(context.Background(), req)
	if err != nil {
		t.Fatal(err)
	}

	// A network enabled later: BSC processing wallet at sequence 5.
	if err := e.svc.RegisterProcessingWallet(context.Background(), resp.KeyId, &signerv1.ProcessingWalletBinding{Chain: signerv1.Chain_CHAIN_EVM, EvmChainId: 56, Sequence: 5}); err != nil {
		t.Fatal(err)
	}
	// Write-once.
	err = e.svc.RegisterProcessingWallet(context.Background(), resp.KeyId, &signerv1.ProcessingWalletBinding{Chain: signerv1.Chain_CHAIN_EVM, EvmChainId: 1, Sequence: 9})
	if !errors.Is(err, ErrAlreadyExists) {
		t.Fatalf("rebind: %v", err)
	}
	if seq, ok, _ := e.svc.ProcessingSequence(resp.KeyId, signerv1.Chain_CHAIN_EVM, 1); !ok || seq != 0 {
		t.Fatalf("ethereum binding changed: %d %v", seq, ok)
	}

	list, err := e.svc.ListProcessingWallets(resp.KeyId)
	if err != nil || len(list) != 3 {
		t.Fatalf("list: %v, %v", list, err)
	}

	for name, b := range map[string]*signerv1.ProcessingWalletBinding{
		"evm without chain id":  {Chain: signerv1.Chain_CHAIN_EVM, Sequence: 1},
		"evm unknown chain id":  {Chain: signerv1.Chain_CHAIN_EVM, EvmChainId: 137},
		"btc with evm chain id": {Chain: signerv1.Chain_CHAIN_BITCOIN, EvmChainId: 1},
		"hardened sequence":     {Chain: signerv1.Chain_CHAIN_TRON, Sequence: 1 << 31},
		"nil":                   nil,
	} {
		if err := e.svc.RegisterProcessingWallet(context.Background(), resp.KeyId, b); !errors.Is(err, ErrInvalidArgument) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := e.svc.RegisterProcessingWallet(context.Background(), "nope", &signerv1.ProcessingWalletBinding{Chain: signerv1.Chain_CHAIN_TRON}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown key: %v", err)
	}

	dup := genReq("idem-dup", "store-dup")
	dup.ProcessingWallets = []*signerv1.ProcessingWalletBinding{
		{Chain: signerv1.Chain_CHAIN_TRON, Sequence: 0},
		{Chain: signerv1.Chain_CHAIN_TRON, Sequence: 1},
	}
	if _, err := e.svc.CreateKey(context.Background(), dup); !errors.Is(err, ErrInvalidArgument) {
		t.Errorf("duplicate binding in CreateKey: %v", err)
	}
}

func TestRotateDEKKeepsKeysUsable(t *testing.T) {
	e := newEnv(t)
	gen, err := e.svc.CreateKey(context.Background(), genReq("g", "store-g"))
	if err != nil {
		t.Fatal(err)
	}
	imp, err := e.svc.CreateKey(context.Background(), importReq("i", "store-i", e.seal("store-i", abandon, "")))
	if err != nil {
		t.Fatal(err)
	}
	pending := e.seal("store-p", "legal winner thank year wave sausage worth useful legal winner thank yellow", "")
	accBefore, _ := e.svc.GetAccountPublicKeys(imp.KeyId)

	// A CreateKey that sealed its mnemonic before the rotation and stores it after.
	rec, _, err := e.svc.buildRecord(context.Background(), "late-key", signerv1.KeyOrigin_KEY_ORIGIN_GENERATED, "store-late", []byte(abandon), nil)
	if err != nil {
		t.Fatal(err)
	}

	e.vault.Lock()
	newPw := []byte("a brand new master password")
	_, n, err := e.vault.RotateDEK([]byte("correct horse battery staple"), newPw, Reencrypt)
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 { // two key records + one import key
		t.Fatalf("%d records re-encrypted, want 3", n)
	}
	if _, err := e.vault.Unlock(newPw); err != nil {
		t.Fatal(err)
	}

	err = e.db.Update(func(tx *storage.Txn) error { return vault.CheckCurrent(tx, rec.Sealed) })
	if !errors.Is(err, vault.ErrStaleDEK) {
		t.Fatalf("a record sealed before the rotation must be refused: %v", err)
	}

	// Both keys still derive their addresses.
	for _, id := range []string{gen.KeyId, imp.KeyId} {
		if _, err := e.svc.DeriveAddresses(context.Background(), id, []*signerv1.Derivation{{Chain: signerv1.Chain_CHAIN_TON}}); err != nil {
			t.Fatalf("derive after rotation: %v", err)
		}
	}
	got, _ := e.svc.DeriveAddresses(context.Background(), imp.KeyId, []*signerv1.Derivation{{Chain: signerv1.Chain_CHAIN_EVM}})
	if got[0].Address != "0x9858effd232b4033e47d90003d41ec34ecaeda94" {
		t.Fatalf("imported key derives %s after rotation", got[0].Address)
	}
	// Public data and its signatures are unchanged.
	accAfter, _ := e.svc.GetAccountPublicKeys(imp.KeyId)
	for i := range accBefore {
		if !bytes.Equal(accBefore[i].Signature, accAfter[i].Signature) {
			t.Fatal("account key attestation changed")
		}
	}
	// The import key issued before the rotation still opens blobs sealed to it.
	if _, err := e.svc.CreateKey(context.Background(), importReq("p", "store-p", pending)); err != nil {
		t.Fatalf("import with a pre-rotation import key: %v", err)
	}
	// The dedup index survives (index key unchanged).
	if _, err := e.svc.CreateKey(context.Background(), importReq("dup", "store-dup", e.seal("store-dup", abandon, ""))); !errors.Is(err, ErrImportFailed) {
		t.Fatalf("duplicate after rotation: %v", err)
	}
}
