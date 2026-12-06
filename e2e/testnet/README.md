# End-to-end run on testnet

Testnet only. Every script calls `getNetwork` on `https://soroban-testnet.stellar.org/` first and stops unless the passphrase is `Test SDF Network ; September 2015`. The stellar CLI commands that read the network or send transactions get that RPC URL and passphrase as flags, so they do not depend on the network entries in the CLI config. The one exception is `stellar keys fund`, which uses `--network testnet`.

The run deploys OpenZeppelin smart accounts that use this repository's ML-DSA verifier and signs a native XLM transfer from each of them with `signOzEntry` from `@stellar-pq-kit/oz`.

## Scenarios

Each account has one Default context rule (id 0) with these signers:

| Scenario | Signers |
| --- | --- |
| `mldsa44` | one new ML-DSA-44 key |
| `mldsa65` | one new ML-DSA-65 key |
| `mldsa87` | one new ML-DSA-87 key |
| `hybrid` | the Ed25519 key of `pqkit-e2e-ed25519` and one new ML-DSA-65 key |

A run sends 0.01 XLM through the native Stellar Asset Contract from the account to the fee payer:

1. Simulate in record mode to get the auth entry.
2. Sign it with `signOzEntry`: `preimage-v1`, context rule ids `[0]`, an expiration 100 ledgers after the simulation. The hybrid scenario passes the Ed25519 key as a smart-account-kit `Ed25519Signer` in `extraSigners`.
3. Simulate again in enforce mode, which runs the account's `__check_auth`.
4. Assemble the transaction with that simulation, sign it with the fee payer and submit it.

The negative run signs a valid entry for the `mldsa65` account, flips bit 0 of byte 0 of the signature inside `sig_data`, and submits it with the resources of the valid entry. It must fail on chain, and the diagnostic events must hold the host error `Error(Crypto, InvalidInput)` with the message "failed verification" in the ML-DSA verifier contract.

## Requirements

- Node.js 22.12 or newer. The run used Node.js 24.11.1.
- Stellar CLI 30. The run used 30.0.1.
- Rust with the `wasm32v1-none` target. The run used rustc 1.100.1.
- git and network access to github.com, crates.io and the testnet RPC server and friendbot.

## Commands

From the repository root:

    npm ci
    npm run build
    node e2e/testnet/build-wasm.mjs
    node e2e/testnet/setup.mjs
    node e2e/testnet/run.mjs mldsa44
    node e2e/testnet/run.mjs mldsa65
    node e2e/testnet/run.mjs mldsa87
    node e2e/testnet/run.mjs hybrid
    node e2e/testnet/run.mjs negative

`build-wasm.mjs` clones OpenZeppelin stellar-contracts at tag `v0.9.0-rc.1` into `e2e/testnet/.deps/` (ignored by git), checks that HEAD is commit `1f88887cacd8b4788226db406dbee32527293858`, and builds `multisig-account-example` and `multisig-ed25519-verifier-example` with `stellar contract build --locked`. It builds the ML-DSA verifier from this repository with the same command, and stops if `contracts/`, `Cargo.toml` or `Cargo.lock` has uncommitted changes. It writes the sha256 and source commit of each wasm to `e2e/testnet/.deps/build.json`.

`setup.mjs` creates the CLI identities `pqkit-e2e-feepayer` and `pqkit-e2e-ed25519` if they do not exist, funds the fee payer with `stellar keys fund pqkit-e2e-feepayer --network testnet` if it has no account yet, creates the ML-DSA seed files, uploads the three wasm files, deploys the two verifiers and the four accounts, and sends 10 XLM to each account. Steps already in `deployments.json` are skipped. To deploy from scratch, move `deployments.json` away first.

`run.mjs` writes `results/<scenario>.json` and exits with an error when a transfer does not succeed, or when the negative run does not fail with the verifier error above.

`lib.test.mjs` tests the seed folder guard and the check of the negative run without the network: `node --test e2e/testnet/lib.test.mjs` after `npm run build`.

## Keys

The Stellar secret keys stay in the stellar CLI config. `run.mjs` reads them with `stellar keys secret` when it signs and never prints or writes them. `setup.mjs` reads no secret key: it gets addresses and the Ed25519 public key with `stellar keys public-key`, and the CLI signs its own transactions with `--source-account`.

The ML-DSA seeds are stored outside the repository, one file per scenario named `testnet-e2e-<scenario>.json`, in the folder given by `PQKIT_E2E_KEY_DIR`, or else in a `stellar-pq-kit` folder in the user config directory: `%APPDATA%` on Windows, `~/Library/Application Support` on macOS, `$XDG_CONFIG_HOME` or `~/.config` on Linux. A script stops if that folder is inside the repository; the check compares real paths, with symbolic links and junctions resolved. Seed files are created with the `wx` flag, so an existing file is never replaced. They are test keys: do not use them for anything of value.

Before `setup.mjs` writes a seed file, it restricts the folder. On Windows it runs `icacls <folder> /inheritance:r /grant:r *<SID>:(OI)(CI)F`, with the SID of the current user from `whoami /user`: the inherited access entries are removed and the current user gets full control of the folder, and through inheritance of the files in it. For a folder without explicit entries of other users, such as one the script created, `icacls <folder>` then lists only the current user. On other systems the folder is created with mode `0o700` and the files with mode `0o600`; the scripts do not change the mode of a folder that already exists.

## Result files

`deployments.json` and `results/` hold public data only: contract IDs, wasm sha256 and source commits, transaction hashes, simulation results, fees and the diagnostic events of failed transactions. Long hex values in events are cut to their first 64 characters.

The upload of the two OpenZeppelin wasm files sent no transaction: the CLI printed "Skipping install because wasm already installed", so `upload_txs` is empty and `already_installed` is `true` for them.

## Results of this run

CPU instructions are `cpu_insn` from the `core_metrics` diagnostic event of the landed transaction. Declared instructions are the limit the enforce simulation set in the transaction; for the negative run that is the simulation of the valid entry. Fees are in stroops.

| Scenario | Transaction | Result | CPU instructions | Declared instructions | Fee charged |
| --- | --- | --- | --- | --- | --- |
| `mldsa44` | `da5758289c200f0c6023ffc43b1a7a99dd8b1ca0d42186321011a0b95a5b30d0` | SUCCESS | 3595505 | 3777890 | 398096 |
| `mldsa65` | `66d330d39eecec56e4c45dfc050d58a8233f50a2462e8efe08617fb23da7c9b8` | SUCCESS | 4699192 | 4925412 | 401780 |
| `mldsa87` | `2064d8f80404957891a8cd94edc3fe378fd179764376472250d88c09dea67321` | SUCCESS | 6462421 | 6759015 | 406594 |
| `hybrid` | `eb840271d55af5d445e7c6394aa25b045691890dac876c16d7bd51224a1384da` | SUCCESS | 5959877 | 6249551 | 586632 |
| `negative` | `8d5169beeb6d4fd49c2749272a76aebf0926b419fdb4560fc43e0932ba626350` | FAILED | 4450457 | 4922797 | 21544 |

The negative transaction failed with `invoke_host_function` `trapped`. The diagnostic events show the host's `verify_sig_ml_dsa_65` failing with `Error(Crypto, InvalidInput)` and the message "failed verification", which traps the verifier's `verify` and the account's `__check_auth`, and the Stellar Asset Contract reports `Error(Auth, InvalidAction)`.
