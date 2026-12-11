package main

import (
	"context"
	"fmt"

	"github.com/urfave/cli/v3"

	"github.com/dv-net/dv-signer/internal/build"
)

func versionCMD() *cli.Command {
	return &cli.Command{
		Name:  "version",
		Usage: "print the version",
		Action: func(_ context.Context, _ *cli.Command) error {
			fmt.Println(build.AppName + " version\n" + build.Info())
			return nil
		},
	}
}
