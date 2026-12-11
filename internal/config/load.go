package config

import (
	"github.com/dv-net/mx/cfg"
)

// EnvPrefix prefixes every environment variable of the config, e.g. DV_SIGNER_SERVER_LISTEN.
const EnvPrefix = "DV_SIGNER"

// Load reads config from files (merged in order), then env vars with envPrefix,
// applies defaults and validates (validate tags + Validate() methods).
func Load[T any](configPaths []string, envPrefix string) (*T, error) {
	conf := new(T)

	if err := cfg.Load(conf, LoaderOptions(configPaths, envPrefix)...); err != nil {
		return nil, err
	}

	return conf, nil
}

// LoaderOptions returns mx/cfg options shared by Load and config generators.
func LoaderOptions(configPaths []string, envPrefix string) []cfg.Option {
	return []cfg.Option{
		cfg.WithLoaderConfig(cfg.Config{
			EnvPrefix:  envPrefix,
			Files:      configPaths,
			MergeFiles: true,
			// flags are handled by urfave/cli; aconfig must not parse os.Args
			SkipFlags: true,
		}),
	}
}
