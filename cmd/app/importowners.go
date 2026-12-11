package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/urfave/cli/v3"
	"golang.org/x/sys/unix"
	"google.golang.org/protobuf/encoding/protojson"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/migrate"
)

const (
	maxExportSize = 1 << 30
	walletsChunk  = 1000 // server limit per request
)

func importOwnersCMD() *cli.Command {
	return &cli.Command{
		Name: "import-owners",
		Usage: "import owners of dv-processing from a file made by scripts/export-owners.sql; " +
			"all owners are verified first, any error stops before the first write",
		ArgsUsage: "<file>",
		Flags: []cli.Flag{
			&cli.BoolFlag{Name: "check", Usage: "only verify, write nothing"},
			&cli.StringFlag{Name: "out", Usage: "new file for the result (owner id -> key id, signed cold lists; no secrets)"},
		},
		Action: adminAction(adminImportOwners),
	}
}

func adminImportOwners(ctx context.Context, cl *cli.Command) error {
	check, outPath := cl.Bool("check"), cl.String("out")
	if cl.Args().Len() != 1 || (outPath == "") != check {
		return errors.New("usage: dv-signer admin import-owners --check <file>\n       dv-signer admin import-owners --out <result.jsonl> <file>")
	}
	data, err := readSecretFile(cl.Args().First())
	if err != nil {
		return err
	}
	defer clear(data)
	lines := nonEmptyLines(data)
	if len(lines) == 0 {
		return errors.New("the file has no owners")
	}

	c := dialAdmin(cl)
	st, err := c.signer.Status(ctx, connect.NewRequest(&signerv1.StatusRequest{}))
	if err != nil {
		return err
	}
	evm := st.Msg.EvmChainIds
	failed := 0
	for i, line := range lines {
		if err := verifyOwner(ctx, c, line, evm); err != nil {
			if code := connect.CodeOf(err); code == connect.CodeUnavailable || code == connect.CodeFailedPrecondition || ctx.Err() != nil {
				return err // signer is down or locked: the other owners would fail too
			}
			failed++
			fmt.Fprintf(os.Stderr, "line %d: %s\n", i+1, describeAdminError(err, cl.String("socket")))
		}
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d owners failed verification; nothing was imported", failed, len(lines))
	}
	fmt.Printf("%d owners verified\n", len(lines))
	if check {
		return nil
	}

	out, err := os.OpenFile(outPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() { _ = out.Close() }()

	created, repeated := 0, 0
	for i, line := range lines {
		resp, err := importOwner(ctx, c, line, evm, out)
		if err != nil {
			return &cliError{msg: fmt.Sprintf("line %d: %s\n%d owners were imported before it; fix the cause and run again "+
				"with a new --out: imported owners are not imported twice", i+1, describeAdminError(err, cl.String("socket")), created+repeated)}
		}
		if resp.AlreadyImported {
			repeated++
		} else {
			created++
		}
	}
	fmt.Printf("imported: %d, already imported before: %d\nresult: %s\n", created, repeated, outPath)
	fmt.Println("next: make a backup (dv-signer admin backup), then destroy the export file: it holds mnemonics")
	return nil
}

// verifyOwner checks all wallets of an owner without writing anything.
func verifyOwner(ctx context.Context, c adminClients, line []byte, evm []uint64) error {
	req, skipped, err := migrate.ParseLine(line, evm)
	if err != nil {
		return err
	}
	defer migrate.Wipe(req)
	if len(skipped) != 0 {
		fmt.Printf("owner %s: skipped networks not in networks.evm_chain_ids: %s\n", req.OwnerRef, strings.Join(skipped, ", "))
	}
	req.VerifyOnly = true
	wallets := req.Wallets
	for {
		n := min(len(wallets), walletsChunk)
		req.Wallets = wallets[:n]
		if _, err := callImport(ctx, c, req); err != nil {
			return fmt.Errorf("owner %s: %w", req.OwnerRef, err)
		}
		if wallets = wallets[n:]; len(wallets) == 0 {
			return nil
		}
	}
}

func importOwner(ctx context.Context, c adminClients, line []byte, evm []uint64, out *os.File) (*signerv1.ImportOwnerResponse, error) {
	req, _, err := migrate.ParseLine(line, evm)
	if err != nil {
		return nil, err
	}
	defer migrate.Wipe(req)
	// All wallets are verified already; processing wallets come first.
	req.Wallets = req.Wallets[:min(len(req.Wallets), walletsChunk)]
	resp, err := callImport(ctx, c, req)
	if err != nil {
		return nil, fmt.Errorf("owner %s: %w", req.OwnerRef, err)
	}
	result, err := protojson.Marshal(resp)
	if err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintf(out, "{\"owner_id\":%q,\"result\":%s}\n", req.OwnerRef, result); err != nil {
		return nil, err
	}
	return resp, out.Sync()
}

// callImport waits out the per-client rate limit of the signer.
func callImport(ctx context.Context, c adminClients, req *signerv1.ImportOwnerRequest) (*signerv1.ImportOwnerResponse, error) {
	for {
		resp, err := c.admin.ImportOwner(ctx, connect.NewRequest(req))
		if err == nil {
			return resp.Msg, nil
		}
		if connect.CodeOf(err) != connect.CodeResourceExhausted {
			return nil, err
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// readSecretFile reads a regular file that only its owner can access.
func readSecretFile(path string) ([]byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	switch {
	case !info.Mode().IsRegular():
		return nil, fmt.Errorf("%s is not a regular file", path)
	case info.Mode().Perm()&0o077 != 0:
		return nil, fmt.Errorf("%s has mode %o: it holds mnemonics, run chmod 600 on it", path, info.Mode().Perm())
	case info.Size() > maxExportSize:
		return nil, fmt.Errorf("%s is too large", path)
	}
	// One buffer of the exact size: a growing one would leave copies behind.
	data := make([]byte, info.Size())
	if _, err := io.ReadFull(f, data); err != nil {
		clear(data)
		return nil, err
	}
	return data, nil
}

func nonEmptyLines(data []byte) [][]byte {
	var out [][]byte
	for line := range bytes.Lines(data) {
		if line = bytes.TrimSpace(line); len(line) != 0 {
			out = append(out, line)
		}
	}
	return out
}
