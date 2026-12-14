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
	"github.com/dv-net/dv-signer/pkg/attest"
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
			{
				Name:  "change-password",
				Usage: "change the master password (--rotate-dek: also replace the data key, use it if the password may have leaked)",
				Flags: []cli.Flag{&cli.BoolFlag{
					Name: "rotate-dek",
					Usage: "replace the data key and re-encrypt every stored secret; " +
						"the vault is locked for the rotation and unlocked again with the new password",
				}},
				Action: adminAction(adminChangePassword),
			},
			{Name: "backup", Usage: "write an encrypted checkpoint into storage.backup_dir", Action: adminAction(adminBackup)},
			{
				Name:      "reset-totp",
				Usage:     "delete the TOTP of a key (lost phone); the owner enrolls again through processing",
				ArgsUsage: "<key_id>",
				Action:    adminAction(adminResetTOTP),
			},
			importOwnersCMD(),
			listKeysCMD(),
			exportMnemonicCMD(),
			joinTokenCMD(),
			clientsCMD(),
			removeClientCMD(),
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
	if len(resp.Msg.IdentityPublicKey) > 0 {
		fmt.Printf("identity public key:  %x\nidentity fingerprint: %s\n",
			resp.Msg.IdentityPublicKey, attest.Fingerprint(resp.Msg.IdentityPublicKey))
	}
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
	fmt.Println("put the identity public key (dv-signer admin status) in the dv-processing config as signer.identity_public_key,")
	fmt.Println("checking it against this fingerprint; keep the master password offline")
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

	c := dialAdmin(cl)
	if !cl.Bool("rotate-dek") {
		if _, err := c.admin.ChangeMasterPassword(ctx, connect.NewRequest(&signerv1.ChangeMasterPasswordRequest{
			OldPassword: oldPw,
			NewPassword: newPw,
		})); err != nil {
			return err
		}
		fmt.Println("master password changed")
		fmt.Println("note: the data key is the same; if the old password may have leaked, run again with --rotate-dek")
		return nil
	}

	// The rotation needs a locked vault: lock it and unlock again afterwards.
	st, err := c.signer.Status(ctx, connect.NewRequest(&signerv1.StatusRequest{}))
	if err != nil {
		return err
	}
	wasUnlocked := st.Msg.State == signerv1.VaultState_VAULT_STATE_UNLOCKED
	if wasUnlocked {
		if _, err := c.admin.Lock(ctx, connect.NewRequest(&signerv1.LockRequest{})); err != nil {
			return err
		}
		fmt.Println("vault locked for the rotation")
	}

	resp, err := c.admin.ChangeMasterPassword(ctx, connect.NewRequest(&signerv1.ChangeMasterPasswordRequest{
		OldPassword: oldPw,
		NewPassword: newPw,
		RotateDek:   true,
	}))
	if err != nil {
		if wasUnlocked {
			return &cliError{msg: describeAdminError(err, cl.String("socket")) +
				"\nnothing was changed; the vault is LOCKED: unlock it with the current (old) password"}
		}
		return err
	}
	fmt.Printf("data key rotated, %d records re-encrypted, master password changed\n", resp.Msg.RecordsReencrypted)

	if wasUnlocked {
		u, err := c.admin.Unlock(ctx, connect.NewRequest(&signerv1.UnlockRequest{MasterPassword: newPw}))
		if err != nil {
			return &cliError{msg: "rotation done, but unlock failed: " + describeAdminError(err, cl.String("socket")) +
				"\nrun `dv-signer admin unlock` with the NEW password"}
		}
		if u.Msg.State != signerv1.VaultState_VAULT_STATE_UNLOCKED {
			return errors.New("rotation done, but the vault did not unlock; run `dv-signer admin unlock` with the NEW password")
		}
		fmt.Println("vault unlocked with the new password")
	}
	fmt.Println("destroy every backup made before now: with the old password it still opens the old data")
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

func adminResetTOTP(ctx context.Context, cl *cli.Command) error {
	keyID := cl.Args().First()
	if keyID == "" || cl.Args().Len() != 1 {
		return errors.New("usage: dv-signer admin reset-totp <key_id>")
	}
	if _, err := dialAdmin(cl).admin.ResetTOTP(ctx, connect.NewRequest(&signerv1.ResetTOTPRequest{KeyId: keyID})); err != nil {
		return err
	}
	fmt.Printf("TOTP of %s deleted; withdrawals and cold list changes are blocked until the owner enrolls again\n", keyID)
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
