package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"runtime"

	"github.com/dv-net/mx/logger"
	mxsignal "github.com/dv-net/mx/util/signal"

	"github.com/urfave/cli/v3"
)

var (
	appName    = "dv-signer"
	version    = "local"
	commitHash = "unknown"
	buildDate  = "unknown"
	envPrefix  = "DV_SIGNER"
)

func getVersion() string { return version + "-" + commitHash }

func getBuildInfo() string {
	return fmt.Sprintf(
		"\nrelease: %s\ncommit hash: %s\nbuild date: %s\ngo version: %s",
		version,
		commitHash,
		buildDate,
		runtime.Version(),
	)
}

func defaultLoggerOpts() []logger.Option {
	return []logger.Option{
		logger.WithAppName(appName),
		logger.WithAppVersion(getVersion()),
	}
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), mxsignal.Shutdown()...)
	defer cancel()

	// init default logger
	l := logger.NewExtended(defaultLoggerOpts()...)

	app := &cli.Command{
		Name:    appName,
		Version: getVersion(),
		Suggest: true,
		Commands: []*cli.Command{
			startCMD(),
			adminCMD(),
			configCMD(),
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
