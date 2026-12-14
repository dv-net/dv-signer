package server

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"testing"

	"connectrpc.com/connect"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/config"
)

func (f *fixture) initVault(t *testing.T) []byte {
	t.Helper()
	ctx := context.Background()
	if _, err := f.admin().Init(ctx, connect.NewRequest(&signerv1.InitRequest{MasterPassword: bytes.Clone(masterPassword)})); err != nil {
		t.Fatal(err)
	}
	st, err := f.adminStatus().Status(ctx, connect.NewRequest(&signerv1.StatusRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	return st.Msg.IdentityPublicKey
}

func (f *fixture) joinToken(t *testing.T, req *signerv1.CreateJoinTokenRequest) []byte {
	t.Helper()
	resp, err := f.admin().CreateJoinToken(context.Background(), connect.NewRequest(req))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(resp.Msg.ServerPin, mustDecodeHex(t, spkiPin(f.server.Leaf))) {
		t.Fatalf("server pin %x", resp.Msg.ServerPin)
	}
	return resp.Msg.Secret
}

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func status(c *fixture, cert *tls.Certificate) error {
	_, err := c.signer(cert).Status(context.Background(), connect.NewRequest(&signerv1.StatusRequest{}))
	return err
}

func TestJoinFlow(t *testing.T) {
	f := start(t, func(c *config.Server) { c.Clients = nil }) // only joined clients
	ctx := context.Background()

	// No open token: an unknown client is refused in the handshake.
	if err := status(f, &f.stranger); err == nil {
		t.Fatal("unknown client without a join token was let in")
	}

	// A token needs an initialized vault.
	_, err := f.admin().CreateJoinToken(ctx, connect.NewRequest(&signerv1.CreateJoinTokenRequest{}))
	wantCode(t, err, connect.CodeFailedPrecondition)
	identity := f.initVault(t)

	secret := f.joinToken(t, &signerv1.CreateJoinTokenRequest{})

	// While the token is open the stranger connects, but may call only Join.
	wantCode(t, status(f, &f.stranger), connect.CodePermissionDenied)
	_, err = f.signer(&f.stranger).CreateKey(ctx, connect.NewRequest(&signerv1.CreateKeyRequest{}))
	wantCode(t, err, connect.CodePermissionDenied)
	_, err = f.signer(&f.stranger).Join(ctx, connect.NewRequest(&signerv1.JoinRequest{Secret: []byte("wrong secret, 16+")}))
	wantCode(t, err, connect.CodePermissionDenied)

	resp, err := f.signer(&f.stranger).Join(ctx, connect.NewRequest(&signerv1.JoinRequest{Secret: bytes.Clone(secret)}))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Msg.ClientName != "dv-processing" || resp.Msg.Role != signerv1.Role_ROLE_PROCESSING || !bytes.Equal(resp.Msg.IdentityPublicKey, identity) {
		t.Fatalf("join response %+v", resp.Msg)
	}

	// Now a processing client.
	if err := status(f, &f.stranger); err != nil {
		t.Fatal(err)
	}
	_, err = f.signer(&f.stranger).CreateKey(ctx, connect.NewRequest(&signerv1.CreateKeyRequest{}))
	wantCode(t, err, connect.CodeInvalidArgument) // allowed, empty request

	// A retried join of a registered client succeeds without a secret.
	if _, err := f.signer(&f.stranger).Join(ctx, connect.NewRequest(&signerv1.JoinRequest{})); err != nil {
		t.Fatal(err)
	}

	// The token is used up: another unknown client is refused again.
	if err := status(f, &f.stranger2); err == nil {
		t.Fatal("a used token still lets unknown clients in")
	}

	// The name is taken: without replace the second client can not join.
	secret = f.joinToken(t, &signerv1.CreateJoinTokenRequest{})
	_, err = f.signer(&f.stranger2).Join(ctx, connect.NewRequest(&signerv1.JoinRequest{Secret: bytes.Clone(secret)}))
	wantCode(t, err, connect.CodeAlreadyExists)

	// With replace it joins and the old client is removed.
	secret = f.joinToken(t, &signerv1.CreateJoinTokenRequest{Replace: true})
	if _, err := f.signer(&f.stranger2).Join(ctx, connect.NewRequest(&signerv1.JoinRequest{Secret: bytes.Clone(secret)})); err != nil {
		t.Fatal(err)
	}
	list, err := f.admin().ListClients(ctx, connect.NewRequest(&signerv1.ListClientsRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if len(list.Msg.Clients) != 1 || list.Msg.Clients[0].Pin != spkiPin(f.stranger2.Leaf) || list.Msg.Clients[0].Source != "joined" {
		t.Fatalf("clients %+v", list.Msg.Clients)
	}

	// Remove the client: it is refused from the next request. (The first of the two
	// tokens above is still open, so the handshake passes and the request gets 403.)
	if _, err := f.admin().RemoveClient(ctx, connect.NewRequest(&signerv1.RemoveClientRequest{Pin: spkiPin(f.stranger2.Leaf)})); err != nil {
		t.Fatal(err)
	}
	if err := status(f, &f.stranger2); err == nil {
		t.Fatalf("removed client: %v", err)
	}
}

func TestJoinNotOnSocketAndConfigClients(t *testing.T) {
	f := start(t, nil)
	ctx := context.Background()
	f.initVault(t)

	// The admin role can not call Join.
	_, err := f.adminStatus().Join(ctx, connect.NewRequest(&signerv1.JoinRequest{}))
	wantCode(t, err, connect.CodePermissionDenied)

	// A client from config gets its registration from Join, and can not be removed.
	resp, err := f.signer(&f.monitoring).Join(ctx, connect.NewRequest(&signerv1.JoinRequest{}))
	if err != nil {
		t.Fatal(err)
	}
	if resp.Msg.ClientName != "monitoring" || resp.Msg.Role != signerv1.Role_ROLE_MONITORING {
		t.Fatalf("join %+v", resp.Msg)
	}
	_, err = f.admin().RemoveClient(ctx, connect.NewRequest(&signerv1.RemoveClientRequest{Pin: spkiPin(f.processing.Leaf)}))
	wantCode(t, err, connect.CodeFailedPrecondition)

	// The secret never reaches the audit log.
	secret := f.joinToken(t, &signerv1.CreateJoinTokenRequest{Name: "probe", Role: signerv1.Role_ROLE_MONITORING})
	if _, err := f.signer(&f.stranger).Join(ctx, connect.NewRequest(&signerv1.JoinRequest{Secret: bytes.Clone(secret)})); err != nil {
		t.Fatal(err)
	}
	entries, raw := f.auditEntries(t)
	for _, form := range []string{hex.EncodeToString(secret), base64.StdEncoding.EncodeToString(secret), base64.RawURLEncoding.EncodeToString(secret)} {
		if bytes.Contains(raw, []byte(form)) {
			t.Fatal("join secret in the log")
		}
	}
	if bytes.Contains(raw, secret) {
		t.Fatal("join secret in the log")
	}
	e := find(entries, "Join", func(e entryJSON) bool { return e.s("joined") == "true" })
	if e == nil || e.s("client_name") != "probe" || e.s("client_pin") != spkiPin(f.stranger.Leaf) || e.s("client") != "joining" {
		t.Fatalf("join audit entry %v", e)
	}
}
