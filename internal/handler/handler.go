// Package handler implements the RPC methods of SignerService and AdminService.
//
// A handler only translates: it turns a proto request into a service call and
// a service error into a connect code. Business rules live in the services
// (internal/keys, internal/sign, internal/vault); authentication, roles,
// rate limiting and transport live in internal/server.
package handler

import (
	"time"

	"github.com/dv-net/dv-signer/api/signer/v1/signerv1connect"
	"github.com/dv-net/dv-signer/internal/keys"
	"github.com/dv-net/dv-signer/internal/migrate"
	"github.com/dv-net/dv-signer/internal/policy"
	"github.com/dv-net/dv-signer/internal/sign"
	"github.com/dv-net/dv-signer/internal/storage"
	"github.com/dv-net/dv-signer/internal/vault"
)

// Deps are the services behind the handlers.
type Deps struct {
	Vault   *vault.Vault
	Keys    *keys.Service
	Sign    *sign.Service
	Policy  *policy.Service
	Migrate *migrate.Service
	// Reencrypt re-seals every stored secret for a DEK rotation.
	Reencrypt func(tx *storage.Txn, rewrap vault.Rewrap) (int, error)
	DB        *storage.DB
	BackupDir string
	// ExportInterval: at most one ExportMnemonic per interval.
	ExportInterval time.Duration
	EVMChainIDs    []uint64
	Version        string
	Now            func() time.Time
}

// NewSigner returns the SignerService implementation.
func NewSigner(d Deps) signerv1connect.SignerServiceHandler {
	return &signerHandler{
		vault:       d.Vault,
		keys:        d.Keys,
		sign:        d.Sign,
		policy:      d.Policy,
		migrate:     d.Migrate,
		version:     d.Version,
		evmChainIDs: d.EVMChainIDs,
	}
}

// NewAdmin returns the AdminService implementation.
func NewAdmin(d Deps) signerv1connect.AdminServiceHandler {
	if d.Now == nil {
		d.Now = time.Now
	}
	return &adminHandler{
		vault:          d.Vault,
		keys:           d.Keys,
		exportInterval: d.ExportInterval,
		policy:         d.Policy,
		migrate:        d.Migrate,
		reencrypt:      d.Reencrypt,
		db:             d.DB,
		backupDir:      d.BackupDir,
		now:            d.Now,
	}
}
