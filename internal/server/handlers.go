package server

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/api/signer/v1/signerv1connect"
	"github.com/dv-net/dv-signer/internal/storage"
	"github.com/dv-net/dv-signer/internal/vault"
)

func vaultState(s vault.State) signerv1.VaultState {
	switch s {
	case vault.StateUninitialized:
		return signerv1.VaultState_VAULT_STATE_UNINITIALIZED
	case vault.StateLocked:
		return signerv1.VaultState_VAULT_STATE_LOCKED
	case vault.StateUnlocked:
		return signerv1.VaultState_VAULT_STATE_UNLOCKED
	case vault.StateCooldown:
		return signerv1.VaultState_VAULT_STATE_COOLDOWN
	default:
		return signerv1.VaultState_VAULT_STATE_UNSPECIFIED
	}
}

// vaultError maps vault errors to connect codes. Messages are static: no secrets.
func vaultError(err error) error {
	switch {
	case errors.Is(err, vault.ErrUninitialized), errors.Is(err, vault.ErrLocked),
		errors.Is(err, vault.ErrCooldown), errors.Is(err, vault.ErrAlreadyInitialized):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, vault.ErrWeakPassword):
		return connect.NewError(connect.CodeInvalidArgument, err)
	case errors.Is(err, vault.ErrWrongPassword):
		return connect.NewError(connect.CodePermissionDenied, err)
	default:
		return connect.NewError(connect.CodeInternal, errors.New("internal error"))
	}
}

// ----- SignerService -----

type signerHandler struct {
	signerv1connect.UnimplementedSignerServiceHandler

	vault       *vault.Vault
	version     string
	evmChainIDs []uint64
}

func (h *signerHandler) Status(_ context.Context, _ *connect.Request[signerv1.StatusRequest]) (*connect.Response[signerv1.StatusResponse], error) {
	st, until := h.vault.Status()
	resp := &signerv1.StatusResponse{
		State:       vaultState(st),
		Version:     h.version,
		EvmChainIds: h.evmChainIDs,
	}
	if st == vault.StateCooldown {
		resp.CooldownUntil = timestamppb.New(until)
	}
	return connect.NewResponse(resp), nil
}

// ----- AdminService -----

type adminHandler struct {
	signerv1connect.UnimplementedAdminServiceHandler

	vault     *vault.Vault
	db        *storage.DB
	backupDir string
	now       func() time.Time
}

func (h *adminHandler) Init(_ context.Context, req *connect.Request[signerv1.InitRequest]) (*connect.Response[signerv1.InitResponse], error) {
	defer clear(req.Msg.MasterPassword)

	if req.Msg.RecoveryThreshold != 0 || req.Msg.RecoveryShares != 0 {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("recovery shares are not implemented yet"))
	}
	fp, err := h.vault.Init(req.Msg.MasterPassword)
	if err != nil {
		return nil, vaultError(err)
	}
	return connect.NewResponse(&signerv1.InitResponse{IdentityFingerprint: fp}), nil
}

// Unlock reports a wrong password in the response (state + attempts left)
// rather than as an error, so the CLI can show how many attempts remain.
func (h *adminHandler) Unlock(_ context.Context, req *connect.Request[signerv1.UnlockRequest]) (*connect.Response[signerv1.UnlockResponse], error) {
	defer clear(req.Msg.MasterPassword)

	left, err := h.vault.Unlock(req.Msg.MasterPassword)
	if err != nil && !errors.Is(err, vault.ErrWrongPassword) {
		return nil, vaultError(err)
	}
	st, _ := h.vault.Status()
	return connect.NewResponse(&signerv1.UnlockResponse{
		State:        vaultState(st),
		AttemptsLeft: uint32(max(left, 0)), //nolint:gosec // small
	}), nil
}

func (h *adminHandler) Lock(context.Context, *connect.Request[signerv1.LockRequest]) (*connect.Response[signerv1.LockResponse], error) {
	h.vault.Lock()
	return connect.NewResponse(&signerv1.LockResponse{}), nil
}

func (h *adminHandler) ChangeMasterPassword(_ context.Context, req *connect.Request[signerv1.ChangeMasterPasswordRequest]) (*connect.Response[signerv1.ChangeMasterPasswordResponse], error) {
	defer clear(req.Msg.OldPassword)
	defer clear(req.Msg.NewPassword)

	if _, err := h.vault.ChangePassword(req.Msg.OldPassword, req.Msg.NewPassword); err != nil {
		return nil, vaultError(err)
	}
	return connect.NewResponse(&signerv1.ChangeMasterPasswordResponse{}), nil
}

// Backup writes a Pebble checkpoint (encrypted data only) into
// backup_dir/signer-<UTC time>. Restoring also needs the master password.
func (h *adminHandler) Backup(context.Context, *connect.Request[signerv1.BackupRequest]) (*connect.Response[signerv1.BackupResponse], error) {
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
	return connect.NewResponse(&signerv1.BackupResponse{Path: dir, CreatedAt: timestamppb.New(now)}), nil
}
