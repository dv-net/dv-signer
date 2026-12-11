package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"

	"github.com/dv-net/mx/logger"
	mxsignal "github.com/dv-net/mx/util/signal"

	"github.com/urfave/cli/v3"

	"github.com/dv-net/dv-signer/internal/build"
)

func defaultLoggerOpts() []logger.Option {
	return []logger.Option{
		logger.WithAppName(build.AppName),
		logger.WithAppVersion(build.Short()),
	}
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), mxsignal.Shutdown()...)
	defer cancel()

	// init default logger
	l := logger.NewExtended(defaultLoggerOpts()...)

	app := &cli.Command{
		Name:    build.AppName,
		Version: build.Short(),
		Suggest: true,
		Commands: []*cli.Command{
			startCMD(),
			adminCMD(),
			configCMD(),
			auditCheckCMD(),
			versionCMD(),
		},
	}

	// run cli runner
	if err := app.Run(ctx, os.Args); err != nil {
		// Operator commands print a plain message; the server logs as usual.
		var ce *cliError
		if errors.As(err, &ce) {
			fmt.Fprintln(os.Stderr, "error: "+ce.msg)
			os.Exit(1)
		}
		l.Fatalf("failed to run cli runner: %s", err)
	}
}
