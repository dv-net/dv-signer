package main

import (
	"context"

	"github.com/dv-net/dv-signer/internal/config"
	"github.com/dv-net/mx/cfg"
	"github.com/urfave/cli/v3"
)

func cfgPathsFlag() *cli.StringSliceFlag {
	return &cli.StringSliceFlag{
		Name:    "configs",
		Aliases: []string{"c"},
		Usage:   "allows you to use your own paths to configuration files, separated by commas (config.yaml,config.prod.yml,.env)",
		Value:   cli.NewStringSlice("config.yaml").Value(),
	}
}

// generatorOptions loads only defaults (no files) and skips validation,
// so templates can be generated without a real config, certs, etc.
func generatorOptions() []cfg.Option {
	return append(config.LoaderOptions(nil, config.EnvPrefix), cfg.WithValidate(false))
}

func configCMD() *cli.Command {
	return &cli.Command{
		Name:  "config",
		Usage: "validate, gen envs and template for config",
		Commands: []*cli.Command{
			{
				Name:  "genenvs",
				Usage: "generate config.template.yaml and ENVS.md",
				Action: func(_ context.Context, _ *cli.Command) error {
					if err := cfg.GenerateYamlTemplate(new(config.Config), "config.template.yaml", generatorOptions()...); err != nil {
						return err
					}
					return cfg.GenerateMarkdown(new(config.Config), "ENVS.md", generatorOptions()...)
				},
			},
			{
				Name:  "validate",
				Usage: "validate config without starting the server",
				Flags: []cli.Flag{cfgPathsFlag()},
				Action: func(_ context.Context, cl *cli.Command) error {
					_, err := config.Load[config.Config](cl.StringSlice("configs"), config.EnvPrefix)
					return err
				},
			},
			{
				Name:  "usage",
				Usage: "print all env variables with defaults",
				Action: func(_ context.Context, _ *cli.Command) error {
					return cfg.GenerateDefaultEnvs(new(config.Config), "", generatorOptions()...)
				},
			},
		},
	}
}
