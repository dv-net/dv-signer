package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"

	"connectrpc.com/connect"
	"github.com/urfave/cli/v3"
	"golang.org/x/term"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/api/signer/v1/signerv1connect"
	"github.com/dv-net/dv-signer/internal/hardening"
)

const defaultAdminSocket = "/run/dv-signer/admin.sock"

func socketFlag() *cli.StringFlag {
	return &cli.StringFlag{
		Name:  "socket",
		Usage: "admin unix socket of the running signer (server.admin_socket)",
		Value: defaultAdminSocket,
	}
}

func adminCMD() *cli.Command {
	return &cli.Command{
		Name:  "admin",
		Usage: "operator commands over the admin unix socket (run on the signer host)",
		Flags: []cli.Flag{socketFlag()},
		// The CLI holds the master password in memory: protect it like the server.
		Before: func(ctx context.Context, _ *cli.Command) (context.Context, error) {
			if err := hardening.Apply(); err != nil {
				return ctx, &cliError{msg: "process hardening: " + err.Error()}
			}
			return ctx, nil
		},
		Commands: []*cli.Command{
			{Name: "status", Usage: "show vault state", Action: adminAction(adminStatus)},
			{Name: "init", Usage: "create a new vault (asks for a new master password twice)", Action: adminAction(adminInit)},
			{Name: "unlock", Usage: "unlock the vault (asks for the master password)", Action: adminAction(adminUnlock)},
			{Name: "lock", Usage: "wipe keys from memory; signing stops until unlock", Action: adminAction(adminLock)},
			{Name: "change-password", Usage: "re-wrap the vault key with a new master password", Action: adminAction(adminChangePassword)},
			{Name: "backup", Usage: "write an encrypted checkpoint into storage.backup_dir", Action: adminAction(adminBackup)},
		},
	}
}

type adminClients struct {
	admin  signerv1connect.AdminServiceClient
	signer signerv1connect.SignerServiceClient
}

func dialAdmin(cl *cli.Command) adminClients {
	socket := cl.String("socket")
	hc := &http.Client{
		Timeout: 2 * time.Minute, // Argon2 with large memory takes seconds
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", socket)
			},
		},
	}
	const base = "http://dv-signer" // host is ignored, the socket is dialed
	return adminClients{
		admin:  signerv1connect.NewAdminServiceClient(hc, base),
		signer: signerv1connect.NewSignerServiceClient(hc, base),
	}
}

func stateName(s signerv1.VaultState) string {
	switch s {
	case signerv1.VaultState_VAULT_STATE_UNINITIALIZED:
		return "uninitialized"
	case signerv1.VaultState_VAULT_STATE_LOCKED:
		return "locked"
	case signerv1.VaultState_VAULT_STATE_UNLOCKED:
		return "unlocked"
	case signerv1.VaultState_VAULT_STATE_COOLDOWN:
		return "cooldown"
	default:
		return "unknown"
	}
}

func adminStatus(ctx context.Context, cl *cli.Command) error {
	resp, err := dialAdmin(cl).signer.Status(ctx, connect.NewRequest(&signerv1.StatusRequest{}))
	if err != nil {
		return err
	}
	fmt.Printf("vault:   %s\nversion: %s\n", stateName(resp.Msg.State), resp.Msg.Version)
	if resp.Msg.CooldownUntil != nil {
		fmt.Printf("cooldown until: %s\n", resp.Msg.CooldownUntil.AsTime().Local().Format(time.RFC3339))
	}
	return nil
}

func adminInit(ctx context.Context, cl *cli.Command) error {
	pw, err := readNewPassword("New master password: ")
	if err != nil {
		return err
	}
	defer clear(pw)

	resp, err := dialAdmin(cl).admin.Init(ctx, connect.NewRequest(&signerv1.InitRequest{MasterPassword: pw}))
	if err != nil {
		return err
	}
	fmt.Printf("vault initialized and unlocked\nidentity fingerprint: %s\n", resp.Msg.IdentityFingerprint)
	fmt.Println("pin this fingerprint in the dv-processing config; keep the master password offline")
	return nil
}

func adminUnlock(ctx context.Context, cl *cli.Command) error {
	pw, err := readPassword("Master password: ")
	if err != nil {
		return err
	}
	defer clear(pw)

	resp, err := dialAdmin(cl).admin.Unlock(ctx, connect.NewRequest(&signerv1.UnlockRequest{MasterPassword: pw}))
	if err != nil {
		return err
	}
	if resp.Msg.State != signerv1.VaultState_VAULT_STATE_UNLOCKED {
		return fmt.Errorf("wrong master password: vault %s, %d attempts left before cooldown",
			stateName(resp.Msg.State), resp.Msg.AttemptsLeft)
	}
	fmt.Println("vault unlocked")
	return nil
}

func adminLock(ctx context.Context, cl *cli.Command) error {
	if _, err := dialAdmin(cl).admin.Lock(ctx, connect.NewRequest(&signerv1.LockRequest{})); err != nil {
		return err
	}
	fmt.Println("vault locked")
	return nil
}

func adminChangePassword(ctx context.Context, cl *cli.Command) error {
	oldPw, err := readPassword("Current master password: ")
	if err != nil {
		return err
	}
	defer clear(oldPw)
	newPw, err := readNewPassword("New master password: ")
	if err != nil {
		return err
	}
	defer clear(newPw)

	if _, err := dialAdmin(cl).admin.ChangeMasterPassword(ctx, connect.NewRequest(&signerv1.ChangeMasterPasswordRequest{
		OldPassword: oldPw,
		NewPassword: newPw,
	})); err != nil {
		return err
	}
	fmt.Println("master password changed")
	return nil
}

func adminBackup(ctx context.Context, cl *cli.Command) error {
	resp, err := dialAdmin(cl).admin.Backup(ctx, connect.NewRequest(&signerv1.BackupRequest{}))
	if err != nil {
		return err
	}
	fmt.Printf("backup written to %s\n", resp.Msg.Path)
	fmt.Println("it is encrypted; restoring it also needs the master password")
	return nil
}

// readPassword reads from the controlling terminal without echo. Never from
// argv, env or a pipe: those leak through /proc, shell history and logs.
func readPassword(prompt string) ([]byte, error) {
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, fmt.Errorf("a terminal is required to enter the password: %w", err)
	}
	defer func() { _ = tty.Close() }()

	if _, err := fmt.Fprint(tty, prompt); err != nil {
		return nil, err
	}
	pw, err := term.ReadPassword(int(tty.Fd())) //nolint:gosec // fd fits int
	_, _ = fmt.Fprintln(tty)
	if err != nil {
		return nil, fmt.Errorf("read password: %w", err)
	}
	if len(pw) == 0 {
		return nil, errors.New("empty password")
	}
	return pw, nil
}

func readNewPassword(prompt string) ([]byte, error) {
	pw, err := readPassword(prompt)
	if err != nil {
		return nil, err
	}
	again, err := readPassword("Repeat: ")
	if err != nil {
		clear(pw)
		return nil, err
	}
	defer clear(again)
	if !bytes.Equal(pw, again) {
		clear(pw)
		return nil, errors.New("passwords do not match")
	}
	return pw, nil
}
