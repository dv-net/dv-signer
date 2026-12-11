package main

import (
	"context"
	"fmt"
	"io"
	"os"

	"github.com/urfave/cli/v3"

	"github.com/dv-net/dv-signer/internal/audit"
)

func auditCheckCMD() *cli.Command {
	return &cli.Command{
		Name:  "audit-check",
		Usage: "check audit log lines for missing entries (gaps in audit_seq)",
		Description: "Reads log lines from FILE or stdin, e.g.\n" +
			"  journalctl -u dv-signer -o cat --since today | dv-signer audit-check\n" +
			"  dv-signer audit-check /var/log/remote/dv-signer.log\n" +
			"Exits with an error if a sequence number is missing or goes backwards.",
		ArgsUsage: "[FILE]",
		Action: func(_ context.Context, cl *cli.Command) error {
			var in io.Reader = os.Stdin
			if f := cl.Args().First(); f != "" {
				fh, err := os.Open(f) //nolint:gosec // operator-supplied path
				if err != nil {
					return &cliError{msg: err.Error()}
				}
				defer func() { _ = fh.Close() }()
				in = fh
			}
			rep, err := audit.Check(in)
			if err != nil {
				return &cliError{msg: err.Error()}
			}
			if rep.Entries == 0 {
				return &cliError{msg: "no audit entries found (is the input the dv-signer log?)"}
			}
			fmt.Printf("%d audit entries, audit_seq %d..%d\n", rep.Entries, rep.First, rep.Last)
			for _, g := range rep.Gaps {
				if g[0] == g[1] {
					fmt.Printf("MISSING entry %d\n", g[0])
				} else {
					fmt.Printf("MISSING entries %d..%d (%d)\n", g[0], g[1], g[1]-g[0]+1)
				}
			}
			for _, b := range rep.Backwards {
				fmt.Printf("SEQUENCE WENT BACK to %d (database restored from a backup or replaced?)\n", b)
			}
			if len(rep.Gaps) > 0 || len(rep.Backwards) > 0 {
				return &cliError{msg: "audit log is incomplete"}
			}
			fmt.Println("no gaps")
			return nil
		},
	}
}
