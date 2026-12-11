package migrate

import (
	"context"
	"errors"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/keys"
	"github.com/dv-net/dv-signer/internal/policy"
	"github.com/dv-net/dv-signer/internal/vault"
	"github.com/dv-net/dv-signer/pkg/importseal"
)

// migrateRequest seals the secrets of request(t) as processing does.
func (e *env) migrateRequest(t *testing.T, ownerRef string, p *signerv1.MigrationPayload,
	seal func(pub []byte, id, owner string, payload []byte) ([]byte, []byte, error),
) *signerv1.MigrateOwnerRequest {
	t.Helper()
	ik, err := e.keys.GetImportKey(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := proto.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	enc, sealed, err := seal(ik.PublicKey, ik.ImportKeyId, ownerRef, raw)
	if err != nil {
		t.Fatal(err)
	}
	r := request(t)
	return &signerv1.MigrateOwnerRequest{
		OwnerRef: ownerRef, ImportKeyId: ik.ImportKeyId, EncapsulatedKey: enc, SealedBlob: sealed,
		Wallets: r.Wallets, ColdWallets: r.ColdWallets,
	}
}

func payload() *signerv1.MigrationPayload {
	return &signerv1.MigrationPayload{Mnemonic: []byte(mnemonic), TotpSecret: []byte("0123456789")}
}

func TestMigrateOwner(t *testing.T) {
	e, ctx := newEnv(t), context.Background()

	resp, err := e.svc.MigrateOwner(ctx, e.migrateRequest(t, owner, payload(), importseal.SealMigration))
	if err != nil || resp.AlreadyImported || resp.KeyId == "" {
		t.Fatal(resp, err)
	}
	if seq, ok, _ := e.keys.ProcessingSequence(resp.KeyId, signerv1.Chain_CHAIN_EVM, 56); !ok || seq != 5 {
		t.Fatal("processing wallet is not bound")
	}
	if err := e.pol.CheckColdList(ctx, resp.KeyId, signerv1.Chain_CHAIN_EVM, resp.ColdLists[0], coldAddr); err != nil {
		t.Fatal(err)
	}
	if _, err := e.pol.EnrollTOTP(ctx, resp.KeyId, "a"); !errors.Is(err, policy.ErrAlreadyEnrolled) {
		t.Fatal("TOTP is not migrated:", err)
	}

	// A retry and the admin import of the same owner return the same key.
	n := e.count(t)
	again, err := e.svc.MigrateOwner(ctx, e.migrateRequest(t, owner, payload(), importseal.SealMigration))
	if err != nil || !again.AlreadyImported || again.KeyId != resp.KeyId || !proto.Equal(again.ColdLists[0], resp.ColdLists[0]) {
		t.Fatal(again, err)
	}
	admin, err := e.svc.ImportOwner(ctx, request(t))
	if err != nil || !admin.AlreadyImported || admin.KeyId != resp.KeyId || e.count(t) != n {
		t.Fatal(admin, err)
	}

	// The same owner with another mnemonic: refused, the key stays.
	other := payload()
	other.Passphrase = []byte("x")
	if _, err := e.svc.MigrateOwner(ctx, e.migrateRequest(t, owner, other, importseal.SealMigration)); !errors.Is(err, keys.ErrAlreadyExists) {
		t.Fatal(err)
	}
	// Another owner with the same mnemonic.
	if _, err := e.svc.MigrateOwner(ctx, e.migrateRequest(t, "another", payload(), importseal.SealMigration)); !errors.Is(err, keys.ErrAlreadyExists) {
		t.Fatal(err)
	}
	if e.count(t) != n {
		t.Fatal("refused migrations wrote records")
	}
}

// An owner imported by the admin first is returned, not imported again.
func TestMigrateOwnerAfterAdminImport(t *testing.T) {
	e, ctx := newEnv(t), context.Background()
	admin, err := e.svc.ImportOwner(ctx, request(t))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := e.svc.MigrateOwner(ctx, e.migrateRequest(t, owner, payload(), importseal.SealMigration))
	if err != nil || !resp.AlreadyImported || resp.KeyId != admin.KeyId {
		t.Fatal(resp, err)
	}
}

// The mnemonic is kept byte for byte, unlike CreateKey.
func TestMigrateOwnerKeepsMnemonicBytes(t *testing.T) {
	e, ctx := newEnv(t), context.Background()
	p := payload()
	p.Mnemonic = []byte(strings.ToUpper(mnemonic))
	// The upper case mnemonic is another seed: the addresses of request(t) do not derive.
	if _, err := e.svc.MigrateOwner(ctx, e.migrateRequest(t, owner, p, importseal.SealMigration)); !errors.Is(err, keys.ErrInvalidArgument) {
		t.Fatal(err)
	}
}

func TestMigrateOwnerRefusals(t *testing.T) {
	e, ctx := newEnv(t), context.Background()
	sealOther := func(pub []byte, id, _ string, p []byte) ([]byte, []byte, error) {
		return importseal.SealMigration(pub, id, "another", p)
	}
	for name, c := range map[string]struct {
		req  *signerv1.MigrateOwnerRequest
		want error
	}{
		"sealed for CreateKey": {e.migrateRequest(t, owner, payload(), importseal.Seal), keys.ErrImportFailed},
		"sealed for another":   {e.migrateRequest(t, owner, payload(), sealOther), keys.ErrImportFailed},
		"no mnemonic":          {e.migrateRequest(t, owner, &signerv1.MigrationPayload{}, importseal.SealMigration), keys.ErrImportFailed},
		"short totp secret": {e.migrateRequest(t, owner, &signerv1.MigrationPayload{Mnemonic: []byte(mnemonic), TotpSecret: []byte("1")},
			importseal.SealMigration), policy.ErrInvalidArgument},
		"no owner": {&signerv1.MigrateOwnerRequest{}, keys.ErrInvalidArgument},
	} {
		if _, err := e.svc.MigrateOwner(ctx, c.req); !errors.Is(err, c.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	tampered := e.migrateRequest(t, owner, payload(), importseal.SealMigration)
	tampered.Wallets[3].Sequence = 4
	if _, err := e.svc.MigrateOwner(ctx, tampered); !errors.Is(err, keys.ErrInvalidArgument) {
		t.Errorf("address mismatch: %v", err)
	}
	unknown := e.migrateRequest(t, owner, payload(), importseal.SealMigration)
	unknown.ImportKeyId = "nope"
	if _, err := e.svc.MigrateOwner(ctx, unknown); !errors.Is(err, keys.ErrImportKeyExpired) {
		t.Errorf("unknown import key: %v", err)
	}

	locked := e.migrateRequest(t, owner, payload(), importseal.SealMigration)
	e.vault.Lock()
	if _, err := e.svc.MigrateOwner(ctx, locked); !errors.Is(err, vault.ErrLocked) {
		t.Errorf("locked: %v", err)
	}
	if n := e.count(t); n != 0 {
		t.Fatalf("%d records written by refused migrations", n)
	}
}
