# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Releases

### Unreleased
- Initial release: key derivation, vault, storage, mTLS server, admin CLI.
- feat: clients join with a one-time code: `dv-signer admin join-token`, `clients`, `remove-client`; RPCs `SignerService.Join`, `AdminService.CreateJoinToken`, `ListClients`, `RemoveClient`; joined clients are stored in the database
- change: TLS clients are trusted only by the pin of their certificate, the client CA is gone; `server.client_ca_file` is ignored (a warning at start), `server.clients` may be empty
