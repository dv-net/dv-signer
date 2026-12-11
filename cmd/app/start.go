package main

import (
	"context"
	"fmt"

	"github.com/dv-net/mx/logger"
	"github.com/urfave/cli/v3"

	"github.com/dv-net/dv-signer/internal/app"
	"github.com/dv-net/dv-signer/internal/config"
)

func startCMD() *cli.Command {
	return &cli.Command{
		Name:  "start",
		Usage: "start the server",
		Flags: []cli.Flag{cfgPathsFlag()},
		Action: func(ctx context.Context, cl *cli.Command) error {
			conf, err := config.Load[config.Config](cl.StringSlice("configs"), config.EnvPrefix)
			if err != nil {
				return fmt.Errorf("failed to load config: %w", err)
			}

			l := logger.NewExtended(append(defaultLoggerOpts(), logger.WithConfig(conf.Log))...)

			a, err := app.New(conf, cl.StringSlice("configs"), l)
			if err != nil {
				return err
			}
			defer func() {
				if err := a.Close(); err != nil {
					l.Errorw("shutdown", "error", err)
				}
			}()

			return a.Run(ctx)
		},
	}
}
