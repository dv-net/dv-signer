package handler

import (
	"context"
	"errors"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/types/known/timestamppb"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/audit"
	"github.com/dv-net/dv-signer/internal/auth"
	"github.com/dv-net/dv-signer/internal/clients"
)

// Join registers the calling TCP client by the pin of its certificate. A
// client that is already registered gets its registration back, so a join
// retried after a lost response succeeds without a new token.
func (h *signerHandler) Join(ctx context.Context, req *connect.Request[signerv1.JoinRequest]) (*connect.Response[signerv1.JoinResponse], error) {
	defer clear(req.Msg.Secret)

	// Checked before the token is consumed: a client can not use the signer
	// before it has an identity anyway.
	identity, err := h.vault.IdentityPublic()
	if err != nil {
		return nil, vaultError(err)
	}
	p, ok := auth.PeerFrom(ctx)
	if !ok || p.Pin == "" {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("join is served on TCP only"))
	}

	var c clients.Client
	if p.Role == signerv1.Role_ROLE_JOINING {
		if c, err = h.clients.Join(p.Pin, req.Msg.Secret); err != nil {
			audit.Set(ctx, "client_pin", p.Pin)
			return nil, clientsError(err)
		}
		audit.Set(ctx, "joined", "true")
	} else if c, ok = h.clients.Lookup(p.Pin); !ok {
		return nil, connect.NewError(connect.CodePermissionDenied, errors.New("client is not registered"))
	}
	audit.Set(ctx, "client_name", c.Name, "client_role", c.Role.String(), "client_pin", c.Pin)

	return connect.NewResponse(&signerv1.JoinResponse{
		IdentityPublicKey: identity,
		ClientName:        c.Name,
		Role:              c.Role,
	}), nil
}

func (h *adminHandler) CreateJoinToken(ctx context.Context, req *connect.Request[signerv1.CreateJoinTokenRequest]) (*connect.Response[signerv1.CreateJoinTokenResponse], error) {
	if _, err := h.vault.IdentityPublic(); err != nil {
		return nil, vaultError(err)
	}
	ttl := time.Duration(req.Msg.TtlSeconds) * time.Second
	secret, expires, err := h.clients.CreateToken(req.Msg.Name, req.Msg.Role, ttl, req.Msg.Replace)
	if err != nil {
		return nil, clientsError(err)
	}
	name, role := req.Msg.Name, req.Msg.Role
	if name == "" {
		name = clients.DefaultName
	}
	if role == signerv1.Role_ROLE_UNSPECIFIED {
		role = signerv1.Role_ROLE_PROCESSING
	}
	audit.Set(ctx, "client_name", name, "client_role", role.String(),
		"expires_at", expires.UTC().Format(time.RFC3339), "replace", boolString(req.Msg.Replace))

	return connect.NewResponse(&signerv1.CreateJoinTokenResponse{
		Secret:    secret,
		ServerPin: h.serverPin,
		ExpiresAt: timestamppb.New(expires),
	}), nil
}

func (h *adminHandler) ListClients(_ context.Context, _ *connect.Request[signerv1.ListClientsRequest]) (*connect.Response[signerv1.ListClientsResponse], error) {
	resp := &signerv1.ListClientsResponse{}
	for _, c := range h.clients.List() {
		ci := &signerv1.ClientInfo{Name: c.Name, Role: c.Role, Pin: c.Pin, Source: c.Source}
		if !c.Created.IsZero() {
			ci.CreatedAt = timestamppb.New(c.Created)
		}
		resp.Clients = append(resp.Clients, ci)
	}
	return connect.NewResponse(resp), nil
}

func (h *adminHandler) RemoveClient(ctx context.Context, req *connect.Request[signerv1.RemoveClientRequest]) (*connect.Response[signerv1.RemoveClientResponse], error) {
	c, err := h.clients.Remove(req.Msg.Pin)
	audit.Set(ctx, "client_pin", req.Msg.Pin)
	if err != nil {
		return nil, clientsError(err)
	}
	audit.Set(ctx, "client_name", c.Name)
	return connect.NewResponse(&signerv1.RemoveClientResponse{}), nil
}

func clientsError(err error) error {
	switch {
	case errors.Is(err, clients.ErrBadSecret):
		return connect.NewError(connect.CodePermissionDenied, err)
	case errors.Is(err, clients.ErrNameTaken):
		return connect.NewError(connect.CodeAlreadyExists, err)
	case errors.Is(err, clients.ErrNotFound):
		return connect.NewError(connect.CodeNotFound, err)
	case errors.Is(err, clients.ErrFromConfig):
		return connect.NewError(connect.CodeFailedPrecondition, err)
	case errors.Is(err, clients.ErrInvalid):
		return connect.NewError(connect.CodeInvalidArgument, err)
	default:
		return connect.NewError(connect.CodeInternal, err)
	}
}

func boolString(b bool) string {
	if b {
		return "true"
	}
	return "false"
}
