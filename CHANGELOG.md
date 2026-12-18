# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
## Releases

### Unreleased

### [0.0.1]
- Initial release: key derivation, vault, storage, mTLS server, admin CLI.
- feat: clients join with a one-time code: `dv-signer admin join-token`, `clients`, `remove-client`; RPCs `SignerService.Join`, `AdminService.CreateJoinToken`, `ListClients`, `RemoveClient`; joined clients are stored in the database
- change: TLS clients are trusted only by the pin of their certificate, the client CA is gone; `server.client_ca_file` is ignored (a warning at start), `server.clients` may be empty
- feat: `SignerService.AttestColdWalletsBatch` attests the cold wallet lists of several chains (e.g. EVM and Tron) with one TOTP code: the code is consumed once, all lists or none change, each chain at most once. A batch of several lists may only remove addresses: each item carries the current list signed by the signer (`current`), new addresses are refused with `cold_list.batch_adds`, so one intercepted code can not add a destination to every chain; adding needs a code per chain
