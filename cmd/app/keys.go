package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"text/tabwriter"
	"time"

	"connectrpc.com/connect"
	"github.com/urfave/cli/v3"
	"golang.org/x/term"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
)

func listKeysCMD() *cli.Command {
	return &cli.Command{
		Name:   "list-keys",
		Usage:  "list keys: key id, owner, origin, fingerprint, creation and last export time",
		Flags:  []cli.Flag{&cli.StringFlag{Name: "owner", Usage: "only keys with this owner_ref (dv-processing owner id for migrated keys)"}},
		Action: adminAction(adminListKeys),
	}
}

func exportMnemonicCMD() *cli.Command {
	return &cli.Command{
		Name: "export-mnemonic",
		Usage: "print the mnemonic of a key to this terminal (asks for the master password again; " +
			"rate limited by vault.export_interval, audited)",
		ArgsUsage: "<key_id>",
		Action:    adminAction(adminExportMnemonic),
	}
}

func originName(o signerv1.KeyOrigin) string {
	switch o {
	case signerv1.KeyOrigin_KEY_ORIGIN_GENERATED:
		return "generated"
	case signerv1.KeyOrigin_KEY_ORIGIN_IMPORTED:
		return "imported"
	case signerv1.KeyOrigin_KEY_ORIGIN_MIGRATED:
		return "migrated"
	default:
		return "unknown"
	}
}

func adminListKeys(ctx context.Context, cl *cli.Command) error {
	c := dialAdmin(cl)
	owner := cl.String("owner")
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "KEY ID\tOWNER\tORIGIN\tFINGERPRINT\tCREATED\tEXPORTED")
	n, token := 0, ""
	for {
		resp, err := c.admin.ListKeys(ctx, connect.NewRequest(&signerv1.ListKeysRequest{PageSize: 1000, PageToken: token}))
		if err != nil {
			return err
		}
		for _, k := range resp.Msg.Keys {
			if owner != "" && k.OwnerRef != owner {
				continue
			}
			exported := "-"
			if k.ExportedAt != nil {
				exported = k.ExportedAt.AsTime().Local().Format(time.DateTime)
			}
			_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n", k.KeyId, k.OwnerRef, originName(k.Origin), k.MasterFingerprint,
				k.CreatedAt.AsTime().Local().Format(time.DateTime), exported)
			n++
		}
		if token = resp.Msg.NextPageToken; token == "" {
			break
		}
	}
	if err := w.Flush(); err != nil {
		return err
	}
	fmt.Printf("%d keys\n", n)
	return nil
}

func adminExportMnemonic(ctx context.Context, cl *cli.Command) error {
	keyID := cl.Args().First()
	if keyID == "" || cl.Args().Len() != 1 {
		return errors.New("usage: dv-signer admin export-mnemonic <key_id>")
	}
	// The mnemonic goes to the controlling terminal (/dev/tty), never to
	// stdout: redirecting stdout or stderr (> file, | tee, > /dev/pts/N) gets
	// nothing. A pty recorder (script, asciinema) can not be told apart from
	// ssh or a terminal emulator; that is up to who may log in to the host.
	tty, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return fmt.Errorf("a terminal is required to show the mnemonic: %w", err)
	}
	defer func() { _ = tty.Close() }()
	if !term.IsTerminal(int(tty.Fd())) { //nolint:gosec // fd fits int
		return errors.New("/dev/tty is not a terminal")
	}
	if !term.IsTerminal(int(os.Stdout.Fd())) { //nolint:gosec // fd fits int
		return errors.New("stdout is redirected: the mnemonic is shown only in the terminal; run the command without redirection")
	}

	_, _ = fmt.Fprintf(tty, "You are about to show the mnemonic of key %s.\n"+
		"Anyone who sees it controls the funds. Make sure nobody watches the screen and the session is not recorded.\n", keyID)
	if mux := terminalMultiplexer(); mux != "" {
		_, _ = fmt.Fprintf(tty, "WARNING: running inside %s: it keeps its own scrollback, which this command can not clear.\n", mux)
	}

	pw, err := readPassword("Master password: ")
	if err != nil {
		return err
	}
	defer clear(pw)

	resp, err := dialAdmin(cl).admin.ExportMnemonic(ctx, connect.NewRequest(&signerv1.ExportMnemonicRequest{KeyId: keyID, MasterPassword: pw}))
	if err != nil {
		return err
	}
	m := resp.Msg
	defer clear(m.Mnemonic)
	defer clear(m.Passphrase)

	// Written as bytes: the mnemonic never becomes a Go string.
	_, _ = fmt.Fprintf(tty, "\nmaster fingerprint: %s\n\nmnemonic:\n\n  ", m.MasterFingerprint)
	_, _ = tty.Write(m.Mnemonic)
	_, _ = tty.Write([]byte("\n\n"))
	if len(m.Passphrase) != 0 {
		_, _ = tty.Write([]byte("BIP39 passphrase (needed together with the mnemonic):\n\n  "))
		_, _ = tty.Write(m.Passphrase)
		_, _ = tty.Write([]byte("\n\n"))
	} else {
		_, _ = tty.Write([]byte("no BIP39 passphrase\n\n"))
	}

	_, _ = tty.Write([]byte("Press Enter to clear the screen... "))
	var b [1]byte
	_, _ = tty.Read(b[:])
	// Clear the screen and the scrollback of the terminal emulator.
	_, _ = tty.Write([]byte("\033[H\033[2J\033[3J"))
	switch terminalMultiplexer() {
	case "tmux":
		_, _ = tty.Write([]byte("now run: tmux clear-history\n"))
	case "screen":
		_, _ = tty.Write([]byte("now clear the scrollback of screen (C-a C, or close the window)\n"))
	}
	fmt.Println("screen cleared; the export is recorded in the audit log and in the key's exported_at")
	return nil
}

func terminalMultiplexer() string {
	switch {
	case os.Getenv("TMUX") != "":
		return "tmux"
	case os.Getenv("STY") != "":
		return "screen"
	default:
		return ""
	}
}
