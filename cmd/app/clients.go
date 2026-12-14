package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"text/tabwriter"
	"time"

	"connectrpc.com/connect"
	"github.com/urfave/cli/v3"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/clients"
	"github.com/dv-net/dv-signer/pkg/joincode"
)

func joinTokenCMD() *cli.Command {
	return &cli.Command{
		Name:  "join-token",
		Usage: "print a one-time join code that connects a client (dv-processing) to this signer",
		Description: "The code holds the signer address, the pin of its certificate and a one-time secret.\n" +
			"On the client host: dv-processing signer join <code>. The client keeps its own key; the signer\n" +
			"registers the pin of its certificate. The code is used once and expires; restarting the\n" +
			"signer cancels it.",
		Flags: []cli.Flag{
			&cli.StringFlag{Name: "addr", Required: true, Usage: "host:port the client connects to (this host as the client sees it)"},
			&cli.StringFlag{Name: "name", Value: clients.DefaultName, Usage: "client name, shown in the audit log"},
			&cli.StringFlag{Name: "role", Value: "processing", Usage: "processing or monitoring"},
			&cli.DurationFlag{Name: "ttl", Value: clients.DefaultTTL, Usage: "how long the code is valid (1m..24h)"},
			&cli.BoolFlag{Name: "replace", Usage: "replace joined clients with the same name (a reinstalled client host)"},
			&cli.BoolFlag{Name: "quiet", Usage: "print only the code"},
		},
		Action: adminAction(adminJoinToken),
	}
}

func clientsCMD() *cli.Command {
	return &cli.Command{
		Name:   "clients",
		Usage:  "list TCP clients: from server.clients and joined",
		Action: adminAction(adminListClients),
	}
}

func removeClientCMD() *cli.Command {
	return &cli.Command{
		Name:      "remove-client",
		Usage:     "remove a joined client: its connections are refused from the next request",
		ArgsUsage: "<pin|name>",
		Action:    adminAction(adminRemoveClient),
	}
}

func adminJoinToken(ctx context.Context, cl *cli.Command) error {
	role, err := clients.ParseRole(cl.String("role"))
	if err != nil {
		return &cliError{msg: err.Error()}
	}
	if err := (joincode.Code{Addr: cl.String("addr"), Secret: make([]byte, joincode.MinSecret)}).Validate(); err != nil {
		return &cliError{msg: fmt.Sprintf("--addr %q must be host:port", cl.String("addr"))}
	}

	resp, err := dialAdmin(cl).admin.CreateJoinToken(ctx, connect.NewRequest(&signerv1.CreateJoinTokenRequest{
		Name:       cl.String("name"),
		Role:       role,
		TtlSeconds: uint32(cl.Duration("ttl") / time.Second), //nolint:gosec // validated by the server (<= 24h)
		Replace:    cl.Bool("replace"),
	}))
	if err != nil {
		return err
	}

	code := joincode.Code{Addr: cl.String("addr"), Secret: resp.Msg.Secret}
	if copy(code.ServerPin[:], resp.Msg.ServerPin) != len(code.ServerPin) {
		return errors.New("signer returned a bad server pin")
	}
	if cl.Bool("quiet") {
		fmt.Println(code.String())
		return nil
	}
	fmt.Printf("join code (single use, valid until %s):\n\n%s\n\non the client host run:\n  dv-processing signer join <code>\n",
		resp.Msg.ExpiresAt.AsTime().Local().Format(time.DateTime+" MST"), code.String())
	return nil
}

func adminListClients(ctx context.Context, cl *cli.Command) error {
	resp, err := dialAdmin(cl).admin.ListClients(ctx, connect.NewRequest(&signerv1.ListClientsRequest{}))
	if err != nil {
		return err
	}
	if len(resp.Msg.Clients) == 0 {
		fmt.Println("no clients: connect one with dv-signer admin join-token")
		return nil
	}
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	_, _ = fmt.Fprintln(w, "NAME\tROLE\tSOURCE\tJOINED\tPIN")
	for _, c := range resp.Msg.Clients {
		joined := "-"
		if c.CreatedAt != nil {
			joined = c.CreatedAt.AsTime().Local().Format(time.DateTime)
		}
		_, _ = fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n", c.Name, roleName(c.Role), c.Source, joined, c.Pin)
	}
	return w.Flush()
}

func adminRemoveClient(ctx context.Context, cl *cli.Command) error {
	if cl.Args().Len() != 1 {
		return &cliError{msg: "usage: dv-signer admin remove-client <pin|name>"}
	}
	arg := cl.Args().First()
	c := dialAdmin(cl)

	pin, err := clients.NormalizePin(arg)
	if err != nil { // a name: find the joined client
		resp, err := c.admin.ListClients(ctx, connect.NewRequest(&signerv1.ListClientsRequest{}))
		if err != nil {
			return err
		}
		var found []string
		for _, ci := range resp.Msg.Clients {
			if ci.Name == arg && ci.Source == clients.SourceJoined {
				found = append(found, ci.Pin)
			}
		}
		switch len(found) {
		case 0:
			return &cliError{msg: fmt.Sprintf("no joined client named %q (see dv-signer admin clients)", arg)}
		case 1:
			pin = found[0]
		default:
			return &cliError{msg: fmt.Sprintf("%d joined clients are named %q: remove one by pin (see dv-signer admin clients)", len(found), arg)}
		}
	}

	if _, err := c.admin.RemoveClient(ctx, connect.NewRequest(&signerv1.RemoveClientRequest{Pin: pin})); err != nil {
		return err
	}
	fmt.Printf("removed client %s\n", pin)
	return nil
}

func roleName(r signerv1.Role) string {
	return strings.ToLower(strings.TrimPrefix(r.String(), "ROLE_"))
}
