<div align="center">

## 🔏 DV Signer

<br>

[🌐 Website](https://dv.net) • [📖 Docs](https://docs.dv.net) • [💬 Support](https://dv.net/#support)

</div>

---

## 💡 Overview

**DV Signer** is the key storage and transaction signing service of the DV.net ecosystem. It keeps the mnemonics of [DV Processing](https://github.com/dv-net/dv-processing) owners in an encrypted vault and signs transactions on request. Mnemonics and private keys exist only inside the signer and are never returned over the API. Written in Go, it exposes a ConnectRPC API over mTLS and is designed to run next to processing on your own infrastructure.

> 🔒 **Isolated keys** — seeds live only in the signer, processing gets addresses and signatures
>
> 🧾 **Verifies before signing** — every transaction is decoded and checked against the signer's own policy
>
> 🌐 **Multi-chain** — EVM, Tron, TON, Bitcoin, Litecoin, Bitcoin Cash, Dogecoin
>
> 🧱 **Small and auditable** — one static binary, embedded Pebble storage, no external database

---

## ✨ Highlights

**🎯 Signing capabilities**
- ✅ BIP-39 / BIP-32 key derivation for EVM, Tron, TON and Bitcoin-family chains
- ✅ The signer parses the transaction and computes the sighash itself; ready-made hashes are never signed
- ✅ TOTP second factor checked by the signer, with lockout after failed codes
- ✅ Owner cold wallet lists attested by the signer identity key
- ✅ Per-network fee caps for EVM, Tron, TON and Bitcoin-family transactions
- ✅ Migration of existing owners from dv-processing

**🔧 Technical features**
- ✅ ConnectRPC API over mTLS with pinned clients and per-method roles
- ✅ Admin API only on a local unix socket, authorized by peer uid
- ✅ Vault encrypted with a master password (Argon2id + XChaCha20-Poly1305), entered only at runtime
- ✅ Audit log with sequence numbers, stored by journald
- ✅ Process hardening: no core dumps, no ptrace, locked memory for secrets
- ✅ Protobuf-first API design with `buf` code generation
- ✅ Signed deb/rpm packages with a hardened systemd unit

---

## 🧭 Architecture at a Glance

```text
cmd/app/              CLI: start, admin, config, audit-check, version
internal/
  app/                Composition root: hardening → storage → vault → keys → policy → sign → server
  server/             Transport: mTLS, client pins, admin unix socket, role and rate limit interceptors
  handler/            ConnectRPC handlers
  keys/               Key creation, import, derivation of public data
  policy/             TOTP, cold wallet lists, withdrawal approvals
  sign/               Transaction decoding and signing (evm, tron, ton, btclike)
  migrate/            Owner import from dv-processing
  vault/              Master password, data key, encryption of secrets
  derive/             BIP-39 / BIP-32 derivation and addresses
  storage/            Pebble storage
  audit/              Audit records
  hardening/          Process protections and file permission checks
pkg/
  attest/             Identity key attestations (used by dv-processing)
  importseal/         HPKE sealing of mnemonics for import (used by dv-processing)
schema/               Protobuf service definitions
artifacts/            Deployment configs (systemd, sysusers, journald, package scripts)
```

---

## 🚀 Getting Started

**Build from source**
```bash
git clone https://github.com/dv-net/dv-signer.git
cd dv-signer

make build
```

The binary will appear at `bin/dv-signer`.

**Run locally**
```bash
# a self-signed server certificate: clients trust it by its pin, there is no CA
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -keyout server.key -out server.pem -days 36500 -subj /CN=dv-signer

cp config.template.yaml config.yaml
# edit config.yaml: server.cert_file / key_file, admin_uids, enabled networks

make start
```

In another terminal, create the vault and connect dv-processing:
```bash
dv-signer admin --socket <server.admin_socket> init
dv-signer admin --socket <server.admin_socket> join-token --addr 127.0.0.1:9443

# on the processing host, with the printed code:
dv-processing signer join -c config.yaml <code>
```

> ℹ️ The master password is entered only from the terminal: never from the config, environment or flags. The signer refuses to run as root.

---

## 🛠 CLI Commands

- `dv-signer start` — start the server.
- `dv-signer admin` — operator commands over the admin unix socket (run on the signer host):
  - `status`, `init`, `unlock`, `lock` — vault state;
  - `change-password [--rotate-dek]` — change the master password;
  - `backup` — write an encrypted checkpoint into `storage.backup_dir`;
  - `list-keys [--owner <ref>]` — list keys;
  - `reset-totp <key_id>` — reset the TOTP of a key;
  - `export-mnemonic <key_id>` — show a mnemonic in the terminal (master password required again, rate limited, audited);
  - `import-owners [--check] [--out <file>] <file>` — migrate owners from dv-processing;
  - `join-token --addr <host:port> [--name] [--role] [--ttl] [--replace]` — print a one-time code that connects a client;
  - `clients`, `remove-client <pin|name>` — list and remove connected clients.
- `dv-signer config` — validate config, generate envs and template.
- `dv-signer audit-check` — check the audit log for missing records.
- `dv-signer version` — print the current version.

**💡 Example — check the audit log**
```bash
journalctl -u dv-signer -o cat | dv-signer audit-check
```

---

## 🧪 Development & Testing

**📦 Install dev tools**
```bash
make install-dev-tools
```

**⚙️ Code generation**
```bash
make genproto     # lint proto and regenerate protobuf & ConnectRPC stubs
make genenvs      # regenerate config.template.yaml and ENVS.md
```

**🔍 Linting, formatting & tests**
```bash
make lint
make fmt
make test
make check        # tidy, fmt, vet, lint, test, govulncheck
```

---

## 📋 Configuration

The service is configured via `config.yaml` (see `config.template.yaml`) and/or environment variables.

All environment variables are prefixed with `DV_SIGNER_` and follow this structure:

| | Category | Prefix | Examples |
|:--|:---------|:-------|:---------|
| 📝 | Logging | `DV_SIGNER_LOG_*` | `DV_SIGNER_LOG_LEVEL`, `DV_SIGNER_LOG_FORMAT` |
| 🔌 | Server | `DV_SIGNER_SERVER_*` | `DV_SIGNER_SERVER_LISTEN`, `DV_SIGNER_SERVER_ADMIN_SOCKET` |
| 🗄️ | Storage | `DV_SIGNER_STORAGE_*` | `DV_SIGNER_STORAGE_PATH`, `DV_SIGNER_STORAGE_BACKUP_DIR` |
| 🔐 | Vault | `DV_SIGNER_VAULT_*` | `DV_SIGNER_VAULT_MAX_UNLOCK_ATTEMPTS`, `DV_SIGNER_VAULT_AUTO_LOCK_IDLE` |
| ⛓️ | Networks | `DV_SIGNER_NETWORKS_*` | `DV_SIGNER_NETWORKS_ENABLED`, `DV_SIGNER_NETWORKS_EVM_CHAIN_IDS` |
| 🛡️ | Policy | `DV_SIGNER_POLICY_*` | `DV_SIGNER_POLICY_TOTP_LOCKOUT`, `DV_SIGNER_POLICY_EVM_MAX_FEE` |

> ℹ️ Full environment variable reference is in [`ENVS.md`](ENVS.md), auto-generated via `make genenvs`.

---

## 📦 Deployment

**Packages**

Release builds are published as signed `deb` and `rpm` packages. A package installs:
- `/usr/bin/dv-signer`;
- the systemd unit `dv-signer.service` and the `dv-signer` system user;
- `/etc/dv-signer/config.template.yaml`.

```bash
cp /etc/dv-signer/config.template.yaml /etc/dv-signer/config.yaml
# edit config.yaml
systemctl enable --now dv-signer
dv-signer admin init
dv-signer admin join-token --addr <this host>:9443   # then on processing: dv-processing signer join <code>
```

The DV install script does all of this, see below.

**Connecting clients**

Clients are trusted only by the pin (sha256 of the public key) of their TLS certificate; neither side uses a CA.
`dv-signer admin join-token` prints a code with the signer address, the pin of its certificate and a one-time secret.
`dv-processing signer join <code>` creates the processing key on its own host, verifies the signer by the pin,
presents the secret and stores the signer identity in its config; the signer stores the pin of the processing
certificate. No private key leaves its host. A code is used once, expires (30 minutes by default) and is
cancelled by a restart; while a code is open, unknown clients may call only `Join`.

Release builds refuse to start when the binary, config or TLS files are writable by the signer user.

---

## 🔐 Security

1. 🔒 **Keys stay inside** — no API method returns a mnemonic, seed or private key; the only export is an admin command on the signer host.
2. 🔑 **Encrypted vault** — secrets are encrypted with a data key protected by the master password; after a restart the signer is locked until an operator unlocks it.
3. ✍️ **mTLS and roles** — both sides are pinned by the public keys of their certificates (no CA), clients join with a one-time code, every method has an explicit list of allowed roles.
4. 🛡️ **Two-factor authentication** — TOTP is verified by the signer itself.
5. 🧾 **Audit** — every call is logged with a sequence number, gaps are detected by `audit-check`.
6. 🧱 **Hardened process** — no core dumps or ptrace, a sandboxed systemd unit, no root.

To report a vulnerability, see [SECURITY.md](SECURITY.md).

---

## 📡 API Services

The ConnectRPC API (binary protobuf only) exposes the following services:

- 🔏 **SignerService** — mTLS on `server.listen`: key creation and import, public keys and addresses, TOTP, cold wallet lists, withdrawal approvals, transaction signing
- 🛠 **AdminService** — unix socket `server.admin_socket` only: vault init / unlock / lock, password change, backups, key listing, owner import

Proto definitions are located in `schema/signer/` and compiled with `buf`.

---

## 📞 Contact

<div align="center">

**Telegram:** [@dv_net_support_bot](https://t.me/dv_net_support_bot) • **Telegram Chat:** [@dv_net_support_chat](https://t.me/dv_net_support_chat) • **Discord:** [discord.gg/Szy2XGsr](https://discord.gg/Szy2XGsr)

**Email:** [support@dv.net](https://dv.net/#support) • **Website:** [dv.net](https://dv.net) • **Documentation:** [docs.dv.net](https://docs.dv.net)

</div>

---

<div align="center">

**© 2026 DV.net** • [DV Technologies Ltd.](https://dv.net)

*Built with ❤️ for the crypto community*

</div>
