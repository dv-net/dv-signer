package handler

import (
	"errors"

	"connectrpc.com/connect"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/keys"
	"github.com/dv-net/dv-signer/internal/policy"
	"github.com/dv-net/dv-signer/internal/sign"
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
		errors.Is(err, vault.ErrCooldown), errors.Is(err, vault.ErrAlreadyInitialized),
		errors.Is(err, vault.ErrNotLocked), errors.Is(err, vault.ErrBusy), errors.Is(err, vault.ErrStaleDEK):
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

// keysError maps keys and vault errors to connect codes. Messages describe
// the request, never secrets; import failures all share one message.
func keysError(err error) error {
	switch {
	case errors.Is(err, keys.ErrImportFailed):
		return connect.NewError(connect.CodeInvalidArgument, keys.ErrImportFailed)
	case errors.Is(err, keys.ErrImportKeyExpired):
		return connect.NewError(connect.CodeFailedPrecondition, keys.ErrImportKeyExpired)
	case errors.Is(err, keys.ErrInvalidArgument):
		return connect.NewError(connect.CodeInvalidArgument, err)
	case errors.Is(err, keys.ErrNotFound):
		return connect.NewError(connect.CodeNotFound, keys.ErrNotFound)
	case errors.Is(err, keys.ErrAlreadyExists):
		return connect.NewError(connect.CodeAlreadyExists, err)
	default:
		return vaultError(err)
	}
}

// signError maps sign errors: a policy refusal is PermissionDenied with a
// PolicyViolation detail (final, do not retry); a locked vault is
// FailedPrecondition (retry after unlock). TOTP state errors are refusals too,
// so a client tells them from a locked vault.
func signError(err error) error {
	var pe *sign.PolicyError
	var rl *policy.RateLimitError
	switch {
	case errors.As(err, &pe):
		return policyViolation(pe.Rule, pe.Detail)
	case errors.As(err, &rl):
		// not a refusal: the same refund is signed once the slot is free
		return connect.NewError(connect.CodeResourceExhausted, rl)
	case errors.Is(err, sign.ErrInvalidArgument), errors.Is(err, policy.ErrInvalidArgument):
		return connect.NewError(connect.CodeInvalidArgument, err)
	case errors.Is(err, policy.ErrNotEnrolled):
		return policyViolation("totp.not_enrolled", policy.ErrNotEnrolled.Error())
	case errors.Is(err, policy.ErrNotConfirmed):
		return policyViolation("totp.not_confirmed", policy.ErrNotConfirmed.Error())
	case errors.Is(err, policy.ErrAlreadyEnrolled):
		return policyViolation("totp.already_confirmed", policy.ErrAlreadyEnrolled.Error())
	case errors.Is(err, policy.ErrAlreadyExists):
		return connect.NewError(connect.CodeAlreadyExists, err)
	default:
		return keysError(err)
	}
}

func policyViolation(rule, detail string) error {
	ce := connect.NewError(connect.CodePermissionDenied, errors.New(rule))
	if d, err := connect.NewErrorDetail(&signerv1.PolicyViolation{Rule: rule, Detail: detail}); err == nil {
		ce.AddDetail(d)
	}
	return ce
}
