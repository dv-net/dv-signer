package main

import (
	"context"
	"fmt"

	"github.com/awnumar/memguard"
	"github.com/dv-net/mx/logger"
	"github.com/urfave/cli/v3"

	"github.com/dv-net/dv-signer/internal/config"
	"github.com/dv-net/dv-signer/internal/hardening"
	"github.com/dv-net/dv-signer/internal/server"
	"github.com/dv-net/dv-signer/internal/storage"
	"github.com/dv-net/dv-signer/internal/vault"
)

func startCMD() *cli.Command {
	return &cli.Command{
		Name:  "start",
		Usage: "start the server",
		Flags: []cli.Flag{cfgPathsFlag()},
		Action: func(ctx context.Context, cl *cli.Command) error {
			// Before anything else: no secret may be loaded into a dumpable process.
			if err := hardening.Apply(); err != nil {
				return fmt.Errorf("process hardening: %w", err)
			}
			defer memguard.Purge()

			conf, err := config.Load[config.Config](cl.StringSlice("configs"), envPrefix)
			if err != nil {
				return fmt.Errorf("failed to load config: %w", err)
			}

			l := logger.NewExtended(append(defaultLoggerOpts(), logger.WithConfig(conf.Log))...)

			db, err := storage.Open(conf.Storage.Path, conf.Storage.CacheSizeMB)
			if err != nil {
				return fmt.Errorf("open storage: %w", err)
			}
			defer func() {
				if err := db.Close(); err != nil {
					l.Errorw("close storage", "error", err)
				}
			}()

			v, err := vault.New(db, vaultOptions(conf.Vault))
			if err != nil {
				return fmt.Errorf("open vault: %w", err)
			}
			defer v.Close()

			state, _ := v.Status()
			l.Infow("starting", "storage", conf.Storage.Path, "vault", state.String())

			srv, err := server.New(conf.Server, server.Deps{
				Vault:       v,
				DB:          db,
				BackupDir:   conf.Storage.BackupDir,
				EVMChainIDs: conf.Networks.EVMChainIDs,
				Version:     getVersion(),
				Log:         l,
			})
			if err != nil {
				return fmt.Errorf("init server: %w", err)
			}
			if err := srv.Listen(); err != nil {
				return err
			}
			return srv.Serve(ctx)
		},
	}
}

func vaultOptions(c config.Vault) vault.Options {
	return vault.Options{
		InitParams: vault.Params{
			MemoryKiB: c.InitArgon2.MemoryMiB * 1024,
			Time:      c.InitArgon2.Time,
			Threads:   uint8(c.InitArgon2.Threads), //nolint:gosec // validated lte=255
		},
		MaxUnlockAttempts: c.MaxUnlockAttempts,
		UnlockCooldown:    c.UnlockCooldown,
	}
}
