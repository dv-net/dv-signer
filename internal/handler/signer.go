package handler

import (
	"context"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/api/signer/v1/signerv1connect"
	"github.com/dv-net/dv-signer/internal/clients"
	"github.com/dv-net/dv-signer/internal/keys"
	"github.com/dv-net/dv-signer/internal/migrate"
	"github.com/dv-net/dv-signer/internal/policy"
	"github.com/dv-net/dv-signer/internal/sign"
	"github.com/dv-net/dv-signer/internal/vault"
	"github.com/dv-net/dv-signer/pkg/attest"
)

type signerHandler struct {
	signerv1connect.UnimplementedSignerServiceHandler

	vault       *vault.Vault
	keys        *keys.Service
	sign        *sign.Service
	policy      *policy.Service
	migrate     *migrate.Service
	version     string
	evmChainIDs []uint64
	clients     *clients.Registry
}

func (h *signerHandler) SignEVM(ctx context.Context, req *connect.Request[signerv1.SignEVMRequest]) (*connect.Response[signerv1.SignEVMResponse], error) {
	resp, err := h.sign.SignEVM(ctx, req.Msg)
	if err != nil {
		return nil, signError(err)
	}
	return connect.NewResponse(resp), nil
}

func (h *signerHandler) GetImportKey(ctx context.Context, _ *connect.Request[signerv1.GetImportKeyRequest]) (*connect.Response[signerv1.GetImportKeyResponse], error) {
	resp, err := h.keys.GetImportKey(ctx)
	if err != nil {
		return nil, keysError(err)
	}
	return connect.NewResponse(resp), nil
}

func (h *signerHandler) CreateKey(ctx context.Context, req *connect.Request[signerv1.CreateKeyRequest]) (*connect.Response[signerv1.CreateKeyResponse], error) {
	resp, err := h.keys.CreateKey(ctx, req.Msg)
	if err != nil {
		return nil, keysError(err)
	}
	return connect.NewResponse(resp), nil
}

func (h *signerHandler) MigrateOwner(ctx context.Context, req *connect.Request[signerv1.MigrateOwnerRequest]) (*connect.Response[signerv1.MigrateOwnerResponse], error) {
	resp, err := h.migrate.MigrateOwner(ctx, req.Msg)
	if err != nil {
		return nil, signError(err)
	}
	return connect.NewResponse(resp), nil
}

func (h *signerHandler) GetAccountPublicKeys(ctx context.Context, req *connect.Request[signerv1.GetAccountPublicKeysRequest]) (*connect.Response[signerv1.GetAccountPublicKeysResponse], error) {
	acc, err := h.keys.GetAccountPublicKeys(req.Msg.KeyId)
	if err != nil {
		return nil, keysError(err)
	}
	identity, err := h.vault.IdentityPublic()
	if err != nil {
		return nil, keysError(err)
	}
	return connect.NewResponse(&signerv1.GetAccountPublicKeysResponse{
		AccountPublicKeys:   acc,
		IdentityFingerprint: attest.Fingerprint(identity),
	}), nil
}

func (h *signerHandler) DeriveAddresses(ctx context.Context, req *connect.Request[signerv1.DeriveAddressesRequest]) (*connect.Response[signerv1.DeriveAddressesResponse], error) {
	addrs, err := h.keys.DeriveAddresses(ctx, req.Msg.KeyId, req.Msg.Derivations)
	if err != nil {
		return nil, keysError(err)
	}
	return connect.NewResponse(&signerv1.DeriveAddressesResponse{Addresses: addrs}), nil
}

func (h *signerHandler) RegisterProcessingWallet(ctx context.Context, req *connect.Request[signerv1.RegisterProcessingWalletRequest]) (*connect.Response[signerv1.RegisterProcessingWalletResponse], error) {
	if err := h.keys.RegisterProcessingWallet(ctx, req.Msg.KeyId, req.Msg.Binding); err != nil {
		return nil, keysError(err)
	}
	return connect.NewResponse(&signerv1.RegisterProcessingWalletResponse{}), nil
}

func (h *signerHandler) ListProcessingWallets(ctx context.Context, req *connect.Request[signerv1.ListProcessingWalletsRequest]) (*connect.Response[signerv1.ListProcessingWalletsResponse], error) {
	bs, err := h.keys.ListProcessingWallets(req.Msg.KeyId)
	if err != nil {
		return nil, keysError(err)
	}
	return connect.NewResponse(&signerv1.ListProcessingWalletsResponse{Bindings: bs}), nil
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
	if identity, err := h.vault.IdentityPublic(); err == nil {
		resp.IdentityPublicKey = identity
	}
	return connect.NewResponse(resp), nil
}

func (h *signerHandler) EnrollTOTP(ctx context.Context, req *connect.Request[signerv1.EnrollTOTPRequest]) (*connect.Response[signerv1.EnrollTOTPResponse], error) {
	uri, err := h.policy.EnrollTOTP(ctx, req.Msg.KeyId, req.Msg.AccountName)
	if err != nil {
		return nil, signError(err)
	}
	return connect.NewResponse(&signerv1.EnrollTOTPResponse{OtpauthUri: uri}), nil
}

func (h *signerHandler) ConfirmTOTP(ctx context.Context, req *connect.Request[signerv1.ConfirmTOTPRequest]) (*connect.Response[signerv1.ConfirmTOTPResponse], error) {
	defer clear(req.Msg.TotpCode)
	if err := h.policy.ConfirmTOTP(ctx, req.Msg.KeyId, req.Msg.TotpCode); err != nil {
		return nil, signError(err)
	}
	return connect.NewResponse(&signerv1.ConfirmTOTPResponse{}), nil
}

func (h *signerHandler) GetTOTPStatus(_ context.Context, req *connect.Request[signerv1.GetTOTPStatusRequest]) (*connect.Response[signerv1.GetTOTPStatusResponse], error) {
	state, locked, err := h.policy.TOTPStatus(req.Msg.KeyId)
	if err != nil {
		return nil, signError(err)
	}
	resp := &signerv1.GetTOTPStatusResponse{State: state}
	if !locked.IsZero() {
		resp.LockedUntil = timestamppb.New(locked)
	}
	return connect.NewResponse(resp), nil
}

func (h *signerHandler) VerifyTOTP(ctx context.Context, req *connect.Request[signerv1.VerifyTOTPRequest]) (*connect.Response[signerv1.VerifyTOTPResponse], error) {
	defer clear(req.Msg.TotpCode)
	if err := h.policy.VerifyTOTP(ctx, req.Msg.KeyId, req.Msg.TotpCode); err != nil {
		return nil, signError(err)
	}
	return connect.NewResponse(&signerv1.VerifyTOTPResponse{}), nil
}

func (h *signerHandler) AttestColdWallets(ctx context.Context, req *connect.Request[signerv1.AttestColdWalletsRequest]) (*connect.Response[signerv1.AttestColdWalletsResponse], error) {
	defer clear(req.Msg.TotpCode)
	list, err := h.policy.AttestColdWallets(ctx, req.Msg.KeyId, req.Msg.Chain, req.Msg.Addresses, req.Msg.TotpCode)
	if err != nil {
		return nil, signError(err)
	}
	return connect.NewResponse(&signerv1.AttestColdWalletsResponse{ColdList: list}), nil
}

func (h *signerHandler) AttestColdWalletsBatch(ctx context.Context, req *connect.Request[signerv1.AttestColdWalletsBatchRequest]) (*connect.Response[signerv1.AttestColdWalletsBatchResponse], error) {
	defer clear(req.Msg.TotpCode)
	lists, err := h.policy.AttestColdWalletsBatch(ctx, req.Msg.KeyId, req.Msg.Lists, req.Msg.TotpCode)
	if err != nil {
		return nil, signError(err)
	}
	return connect.NewResponse(&signerv1.AttestColdWalletsBatchResponse{ColdLists: lists}), nil
}

func (h *signerHandler) ApproveWithdrawal(ctx context.Context, req *connect.Request[signerv1.ApproveWithdrawalRequest]) (*connect.Response[signerv1.ApproveWithdrawalResponse], error) {
	defer clear(req.Msg.TotpCode)
	expires, err := h.policy.ApproveWithdrawal(ctx, req.Msg)
	if err != nil {
		return nil, signError(err)
	}
	return connect.NewResponse(&signerv1.ApproveWithdrawalResponse{ExpiresAt: expires}), nil
}

func (h *signerHandler) SignTron(ctx context.Context, req *connect.Request[signerv1.SignTronRequest]) (*connect.Response[signerv1.SignTronResponse], error) {
	resp, err := h.sign.SignTron(ctx, req.Msg)
	if err != nil {
		return nil, signError(err)
	}
	return connect.NewResponse(resp), nil
}

func (h *signerHandler) SignTON(ctx context.Context, req *connect.Request[signerv1.SignTONRequest]) (*connect.Response[signerv1.SignTONResponse], error) {
	resp, err := h.sign.SignTON(ctx, req.Msg)
	if err != nil {
		return nil, signError(err)
	}
	return connect.NewResponse(resp), nil
}

func (h *signerHandler) SignBitcoinLike(ctx context.Context, req *connect.Request[signerv1.SignBitcoinLikeRequest]) (*connect.Response[signerv1.SignBitcoinLikeResponse], error) {
	resp, err := h.sign.SignBitcoinLike(ctx, req.Msg)
	if err != nil {
		return nil, signError(err)
	}
	return connect.NewResponse(resp), nil
}
