package app

import (
	"context"
	"errors"
	"fmt"
	"math/big"
	"os"
	"slices"
	"strconv"
	"strings"

	"github.com/awnumar/memguard"
	"github.com/dv-net/mx/logger"

	signerv1 "github.com/dv-net/dv-signer/api/signer/v1"
	"github.com/dv-net/dv-signer/internal/audit"
	"github.com/dv-net/dv-signer/internal/build"
	"github.com/dv-net/dv-signer/internal/clients"
	"github.com/dv-net/dv-signer/internal/config"
	"github.com/dv-net/dv-signer/internal/handler"
	"github.com/dv-net/dv-signer/internal/hardening"
	"github.com/dv-net/dv-signer/internal/keys"
	"github.com/dv-net/dv-signer/internal/migrate"
	"github.com/dv-net/dv-signer/internal/policy"
	"github.com/dv-net/dv-signer/internal/server"
	"github.com/dv-net/dv-signer/internal/sign"
	"github.com/dv-net/dv-signer/internal/sign/tron"
	"github.com/dv-net/dv-signer/internal/storage"
	"github.com/dv-net/dv-signer/internal/vault"
)

// App owns every long-lived component.
type App struct {
	conf *config.Config
	log  logger.Logger

	db     *storage.DB
	vault  *vault.Vault
	keys   *keys.Service
	sign   *sign.Service
	policy *policy.Service
	audit  *audit.Log
	server *server.Server
}

// New applies process hardening, checks how the host is set up and builds all
// components. Nothing listens yet; call Run. On error everything opened so far
// is closed. configFiles are the config paths actually loaded.
func New(conf *config.Config, configFiles []string, log logger.Logger) (a *App, err error) {
	// Before anything else: no secret may ever be loaded into a dumpable process.
	if err := hardening.Apply(); err != nil {
		return nil, fmt.Errorf("process hardening: %w", err)
	}
	if err := hardening.RefuseRoot(); err != nil {
		return nil, err
	}
	if err := checkFiles(conf, configFiles, log); err != nil {
		return nil, err
	}

	a = &App{conf: conf, log: log}
	defer func() {
		if err != nil {
			_ = a.Close()
		}
	}()

	if a.db, err = storage.Open(conf.Storage.Path, conf.Storage.CacheSizeMB, log); err != nil {
		return nil, fmt.Errorf("open storage: %w", err)
	}

	if a.vault, err = vault.New(a.db, vaultOptions(conf.Vault)); err != nil {
		return nil, fmt.Errorf("open vault: %w", err)
	}

	a.keys = keys.New(a.db, a.vault, log, keys.Options{
		Networks: keys.Networks{
			Enabled:     conf.Networks.Enabled,
			Testnet:     conf.Networks.Testnet,
			EVMChainIDs: conf.Networks.EVMChainIDs,
		},
	})

	maxFee, err := evmMaxFee(conf.Policy.EVMMaxFee)
	if err != nil {
		return nil, err
	}
	for _, id := range conf.Networks.EVMChainIDs {
		if _, ok := maxFee[id]; !ok && slices.Contains(conf.Networks.Enabled, "evm") {
			log.Warnw("no fee cap for EVM chain: a compromised processing could burn funds as fees", "chain_id", id, "config", "policy.evm_max_fee")
		}
	}
	a.policy = policy.New(a.db, a.vault, a.keys, log, policy.Options{
		Issuer:         conf.Policy.TOTP.Issuer,
		MaxFailures:    conf.Policy.TOTP.MaxFailures,
		Lockout:        conf.Policy.TOTP.Lockout,
		ColdListDelay:  conf.Policy.External.ColdListDelay,
		ApprovalTTL:    conf.Policy.External.ApprovalTTL,
		RefundInterval: conf.Policy.External.RefundInterval,
	})
	var tronFeeCap int64
	if v := conf.Policy.TronMaxFeeLimit; v != "" {
		sun, err := parseDecimal(v, 6)
		if err != nil || !sun.IsInt64() {
			return nil, fmt.Errorf("policy.tron_max_fee_limit: %q is not a TRX amount", v)
		}
		tronFeeCap = sun.Int64()
	} else if slices.Contains(conf.Networks.Enabled, "tron") {
		log.Warnw("no fee_limit cap for Tron: a compromised processing could burn funds as fees", "config", "policy.tron_max_fee_limit")
	}
	tonMaxAttached, err := parseDecimal(conf.Policy.TONMaxAttached, 9)
	if err != nil {
		return nil, fmt.Errorf("policy.ton_max_attached: %q is not a GRAM amount", conf.Policy.TONMaxAttached)
	}
	btcFee := map[signerv1.Chain]uint64{}
	for name, chain := range map[string]signerv1.Chain{
		"btc":  signerv1.Chain_CHAIN_BITCOIN,
		"ltc":  signerv1.Chain_CHAIN_LITECOIN,
		"bch":  signerv1.Chain_CHAIN_BITCOIN_CASH,
		"doge": signerv1.Chain_CHAIN_DOGECOIN,
	} {
		v, ok := conf.Policy.BTCLikeMaxFee[name]
		if !ok {
			if slices.Contains(conf.Networks.Enabled, name) {
				log.Warnw("no fee cap for a bitcoin-like chain: a compromised processing could burn funds as fees", "chain", name, "config", "policy.btclike_max_fee")
			}
			continue
		}
		sat, err := parseDecimal(v, 8)
		if err != nil || !sat.IsUint64() {
			return nil, fmt.Errorf("policy.btclike_max_fee[%s]: %q is not a coin amount", name, v)
		}
		btcFee[chain] = sat.Uint64()
	}
	var tronActivator []byte
	if v := conf.Networks.TronActivatorContract; v != "" {
		if tronActivator, err = tron.ParseAddress(v); err != nil {
			return nil, fmt.Errorf("networks.tron_activator_contract: %w", err)
		}
	} else if slices.Contains(conf.Networks.Enabled, "tron") {
		log.Warnw("no Tron activator contract: activation through the contract is refused", "config", "networks.tron_activator_contract")
	}
	a.sign = sign.New(a.keys, a.policy, log, sign.Options{
		EVMChainIDs:       conf.Networks.EVMChainIDs,
		EVMMaxFee:         maxFee,
		BTCLikeMaxFee:     btcFee,
		TronMaxFeeLimit:   tronFeeCap,
		TronActivator:     tronActivator,
		TONMaxAttached:    tonMaxAttached,
		ProcessingPayout:  conf.Policy.External.ProcessingPayout,
		RefundWithoutTOTP: conf.Policy.External.RefundWithoutTOTP,
	})
	if conf.Policy.External.ProcessingPayout {
		log.Warnw("payouts from the processing wallet without TOTP are enabled", "config", "policy.external.processing_payout")
	}

	if conf.Policy.External.RefundWithoutTOTP {
		log.Warnw("refunds without TOTP are enabled: a compromised processing could send EVM, Tron and TON ones to any address", "config", "policy.external.refund_without_totp")
	}

	a.audit = audit.New(a.db, a.log, nil)

	reg, err := clients.New(a.db, conf.Server.Clients, nil)
	if err != nil {
		return nil, err
	}
	serverPin, err := server.CertPin(conf.Server.CertFile, conf.Server.KeyFile)
	if err != nil {
		return nil, err
	}
	if conf.Server.ClientCAFile != "" {
		log.Warnw("server.client_ca_file is not used: clients are trusted only by their pin; remove it", "config", "server.client_ca_file")
	}

	hd := handler.Deps{
		Vault:          a.vault,
		Keys:           a.keys,
		Sign:           a.sign,
		Policy:         a.policy,
		Migrate:        migrate.New(a.db, a.keys, a.policy),
		Reencrypt:      reencryptAll,
		DB:             a.db,
		BackupDir:      conf.Storage.BackupDir,
		ExportInterval: conf.Vault.ExportInterval,
		EVMChainIDs:    conf.Networks.EVMChainIDs,
		Clients:        reg,
		ServerPin:      serverPin,
		Version:        build.Short(),
	}
	if a.server, err = server.New(conf.Server, log, server.Handlers{
		Signer: handler.NewSigner(hd),
		Admin:  handler.NewAdmin(hd),
	}, a.audit, reg); err != nil {
		return nil, fmt.Errorf("init server: %w", err)
	}

	return a, nil
}

// Run opens the listeners and serves until ctx is done.
func (a *App) Run(ctx context.Context) error {
	state, _ := a.vault.Status()
	a.log.Infow("starting", "storage", a.conf.Storage.Path, "vault", state.String())

	if err := a.server.Listen(); err != nil {
		return err
	}
	return a.server.Serve(ctx)
}

// Close wipes keys from memory and closes storage. Safe after a partial New.
func (a *App) Close() error {
	var err error
	if a.vault != nil {
		a.vault.Close()
	}
	if a.db != nil {
		if cerr := a.db.Close(); cerr != nil {
			err = errors.Join(err, fmt.Errorf("close storage: %w", cerr))
		}
	}
	memguard.Purge()
	return err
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

// evmMaxFee parses policy.evm_max_fee: chain id -> decimal amount of the
// native coin (18 decimals) into wei.
func evmMaxFee(in map[string]string) (map[uint64]*big.Int, error) {
	out := make(map[uint64]*big.Int, len(in))
	for id, v := range in {
		n, err := strconv.ParseUint(id, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("policy.evm_max_fee: bad chain id %q", id)
		}
		wei, err := parseDecimal(v, 18)
		if err != nil {
			return nil, fmt.Errorf("policy.evm_max_fee[%s]: %w", id, err)
		}
		out[n] = wei
	}
	return out, nil
}

// parseDecimal converts "0.01" with 18 decimals into 10000000000000000, exactly.
func parseDecimal(s string, decimals int) (*big.Int, error) {
	whole, frac, _ := strings.Cut(strings.TrimSpace(s), ".")
	if whole == "" {
		whole = "0"
	}
	if len(frac) > decimals {
		return nil, fmt.Errorf("%q has more than %d decimals", s, decimals)
	}
	digits := whole + frac + strings.Repeat("0", decimals-len(frac))
	v, ok := new(big.Int).SetString(digits, 10)
	if !ok || v.Sign() < 0 {
		return nil, fmt.Errorf("%q is not a non-negative decimal", s)
	}
	return v, nil
}

// reencryptAll re-seals every secret owned by any package for vault.RotateDEK.
// A package that seals data with the vault must be listed here.
func reencryptAll(tx *storage.Txn, rewrap vault.Rewrap) (int, error) {
	total := 0
	for _, f := range []func(*storage.Txn, vault.Rewrap) (int, error){keys.Reencrypt, policy.Reencrypt} {
		n, err := f(tx, rewrap)
		if err != nil {
			return 0, err
		}
		total += n
	}
	return total, nil
}

// checkFiles: the binary, config and certificates must not be writable by the
// signer user, the TLS key not accessible by others. Release builds
// (build.Release=true) refuse to start; development builds, where these files
// belong to the developer, only warn.
func checkFiles(conf *config.Config, configFiles []string, log logger.Logger) error {
	spec := hardening.FileSpec{
		ReadOnly: append(slices.Clone(configFiles), conf.Server.CertFile, conf.Server.KeyFile),
		Secret:   []string{conf.Server.KeyFile},
	}
	if exe, err := os.Executable(); err == nil {
		spec.ReadOnly = append(spec.ReadOnly, exe)
	}

	problems := hardening.CheckFiles(spec)
	if len(problems) == 0 {
		return nil
	}
	if !build.IsRelease() {
		for _, p := range problems {
			log.Warnw("insecure file permissions (a release build refuses to start)", "problem", p)
		}
		return nil
	}
	return fmt.Errorf("insecure file permissions:\n  %s", strings.Join(problems, "\n  "))
}
