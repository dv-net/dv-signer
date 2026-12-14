package handler

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/api/signer/v1/signerv1connect"
	"github.com/dv-net/dv-signer/internal/audit"
	"github.com/dv-net/dv-signer/internal/clients"
	"github.com/dv-net/dv-signer/internal/keys"
	"github.com/dv-net/dv-signer/internal/migrate"
	"github.com/dv-net/dv-signer/internal/policy"
	"github.com/dv-net/dv-signer/internal/storage"
	"github.com/dv-net/dv-signer/internal/vault"
)

type adminHandler struct {
	signerv1connect.UnimplementedAdminServiceHandler

	vault          *vault.Vault
	keys           *keys.Service
	exportInterval time.Duration
	policy         *policy.Service
	migrate        *migrate.Service
	reencrypt      func(tx *storage.Txn, rewrap vault.Rewrap) (int, error)
	db             *storage.DB
	backupDir      string
	clients        *clients.Registry
	serverPin      []byte
	now            func() time.Time
}

func (h *adminHandler) Init(ctx context.Context, req *connect.Request[signerv1.InitRequest]) (*connect.Response[signerv1.InitResponse], error) {
	defer clear(req.Msg.MasterPassword)

	if req.Msg.RecoveryThreshold != 0 || req.Msg.RecoveryShares != 0 {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("recovery shares are not implemented yet"))
	}
	fp, err := h.vault.Init(req.Msg.MasterPassword)
	if err != nil {
		return nil, vaultError(err)
	}
	audit.Set(ctx, "identity_fingerprint", fp)
	return connect.NewResponse(&signerv1.InitResponse{IdentityFingerprint: fp}), nil
}

// Unlock reports a wrong password in the response (state + attempts left)
// rather than as an error, so the CLI can show how many attempts remain.
func (h *adminHandler) Unlock(ctx context.Context, req *connect.Request[signerv1.UnlockRequest]) (*connect.Response[signerv1.UnlockResponse], error) {
	defer clear(req.Msg.MasterPassword)

	left, err := h.vault.Unlock(req.Msg.MasterPassword)
	if err != nil && !errors.Is(err, vault.ErrWrongPassword) {
		return nil, vaultError(err)
	}
	st, _ := h.vault.Status()
	result := "unlocked"
	if errors.Is(err, vault.ErrWrongPassword) {
		result = "wrong_password"
	}
	audit.Set(ctx, "result", result, "state", st.String(), "attempts_left", strconv.Itoa(max(left, 0)))
	return connect.NewResponse(&signerv1.UnlockResponse{
		State:        vaultState(st),
		AttemptsLeft: uint32(max(left, 0)), //nolint:gosec // small
	}), nil
}

func (h *adminHandler) Lock(_ context.Context, _ *connect.Request[signerv1.LockRequest]) (*connect.Response[signerv1.LockResponse], error) {
	h.vault.Lock()
	return connect.NewResponse(&signerv1.LockResponse{}), nil
}

func (h *adminHandler) ChangeMasterPassword(ctx context.Context, req *connect.Request[signerv1.ChangeMasterPasswordRequest]) (*connect.Response[signerv1.ChangeMasterPasswordResponse], error) {
	defer clear(req.Msg.OldPassword)
	defer clear(req.Msg.NewPassword)

	audit.Set(ctx, "rotate_dek", strconv.FormatBool(req.Msg.RotateDek))
	if !req.Msg.RotateDek {
		if _, err := h.vault.ChangePassword(req.Msg.OldPassword, req.Msg.NewPassword); err != nil {
			return nil, vaultError(err)
		}
		return connect.NewResponse(&signerv1.ChangeMasterPasswordResponse{}), nil
	}

	_, n, err := h.vault.RotateDEK(req.Msg.OldPassword, req.Msg.NewPassword, h.reencrypt)
	if err != nil {
		return nil, vaultError(err)
	}
	audit.Set(ctx, "records_reencrypted", strconv.Itoa(n))
	return connect.NewResponse(&signerv1.ChangeMasterPasswordResponse{
		DekRotated:         true,
		RecordsReencrypted: uint32(n), //nolint:gosec // record count
	}), nil
}

// Backup writes a Pebble checkpoint (encrypted data only) into
// backup_dir/signer-<UTC time>. Restoring also needs the master password.
func (h *adminHandler) Backup(ctx context.Context, _ *connect.Request[signerv1.BackupRequest]) (*connect.Response[signerv1.BackupResponse], error) {
	if h.backupDir == "" {
		return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New("storage.backup_dir is not set"))
	}
	if err := os.MkdirAll(h.backupDir, 0o700); err != nil {
		return nil, connect.NewError(connect.CodeInternal, fmt.Errorf("create backup dir: %w", err))
	}

	now := h.now().UTC()
	dir := filepath.Join(h.backupDir, "signer-"+now.Format("20060102T150405Z"))
	if err := h.db.Checkpoint(dir); err != nil {
		return nil, connect.NewError(connect.CodeInternal, err)
	}
	audit.Set(ctx, "path", dir)
	return connect.NewResponse(&signerv1.BackupResponse{Path: dir, CreatedAt: timestamppb.New(now)}), nil
}

// ListKeys returns key metadata; never key material.
func (h *adminHandler) ListKeys(_ context.Context, req *connect.Request[signerv1.ListKeysRequest]) (*connect.Response[signerv1.ListKeysResponse], error) {
	list, next, err := h.keys.ListKeys(req.Msg.PageSize, req.Msg.PageToken)
	if err != nil {
		return nil, keysError(err)
	}
	return connect.NewResponse(&signerv1.ListKeysResponse{Keys: list, NextPageToken: next}), nil
}

// ExportMnemonic is the only RPC that returns key material (admin socket only).
// The response buffers belong to connect and can not be wiped after sending.
func (h *adminHandler) ExportMnemonic(ctx context.Context, req *connect.Request[signerv1.ExportMnemonicRequest]) (*connect.Response[signerv1.ExportMnemonicResponse], error) {
	defer clear(req.Msg.MasterPassword)

	e, err := h.keys.ExportMnemonic(ctx, req.Msg.KeyId, req.Msg.MasterPassword, h.exportInterval)
	if err != nil {
		if errors.Is(err, keys.ErrExportTooSoon) {
			return nil, connect.NewError(connect.CodeFailedPrecondition, err)
		}
		return nil, keysError(err)
	}
	return connect.NewResponse(&signerv1.ExportMnemonicResponse{
		Mnemonic: e.Mnemonic, Passphrase: e.Passphrase, MasterFingerprint: e.MasterFingerprint,
	}), nil
}

func (h *adminHandler) ImportOwner(ctx context.Context, req *connect.Request[signerv1.ImportOwnerRequest]) (*connect.Response[signerv1.ImportOwnerResponse], error) {
	defer migrate.Wipe(req.Msg)

	resp, err := h.migrate.ImportOwner(ctx, req.Msg)
	if err != nil {
		return nil, signError(err)
	}
	return connect.NewResponse(resp), nil
}

func (h *adminHandler) ResetTOTP(ctx context.Context, req *connect.Request[signerv1.ResetTOTPRequest]) (*connect.Response[signerv1.ResetTOTPResponse], error) {
	if err := h.policy.ResetTOTP(ctx, req.Msg.KeyId); err != nil {
		return nil, signError(err)
	}
	return connect.NewResponse(&signerv1.ResetTOTPResponse{}), nil
}
