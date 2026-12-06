# End-to-end run on testnet

Deploys OpenZeppelin smart accounts that use this repository's ML-DSA verifier, and signs a native XLM transfer from each with `signOzEntry` from `@stellar-pq-kit/oz`.

Testnet only. Every script first calls `getNetwork` on `https://soroban-testnet.stellar.org/` and stops unless the passphrase is `Test SDF Network ; September 2015`. CLI commands that use the network get that RPC URL and passphrase as flags, not from the CLI config, except `stellar keys fund`, which uses `--network testnet`.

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
2. Sign it with `signOzEntry`: `preimage-v1`, context rule ids `[0]`, expiration 100 ledgers after the simulation. `hybrid` adds the Ed25519 key as a smart-account-kit `Ed25519Signer` in `extraSigners`.
3. Simulate in enforce mode, which runs the account's `__check_auth`.
4. Assemble with that simulation, sign with the fee payer and submit.

The negative run signs a valid entry for the `mldsa65` account, flips bit 0 of byte 0 of the signature inside `sig_data`, and submits it with the resources of the valid entry. It must fail on chain with the ML-DSA verifier's host error `Error(Crypto, InvalidInput)` "failed verification" in the diagnostic events.

## Commands

Needs Node.js 22.12 or newer, Stellar CLI 30, Rust with `wasm32v1-none`, git, and network access to github.com, crates.io, the testnet RPC server and friendbot. The run used Node.js 24.11.1, Stellar CLI 30.0.1 and rustc 1.100.1. From the repository root:

    npm ci
    npm run build
    node e2e/testnet/build-wasm.mjs
    node e2e/testnet/setup.mjs
    node e2e/testnet/run.mjs mldsa44
    node e2e/testnet/run.mjs mldsa65
    node e2e/testnet/run.mjs mldsa87
    node e2e/testnet/run.mjs hybrid
    node e2e/testnet/run.mjs negative

- `build-wasm.mjs` clones OpenZeppelin stellar-contracts tag `v0.9.0-rc.1` into `.deps/` (ignored by git) and checks that HEAD is commit `1f88887cacd8b4788226db406dbee32527293858`. It builds `multisig-account-example`, `multisig-ed25519-verifier-example` and this repository's verifier with `stellar contract build --locked`, stopping if `contracts/`, `Cargo.toml` or `Cargo.lock` has uncommitted changes. It writes each wasm's sha256 and source commit to `.deps/build.json`.
- `setup.mjs` creates the CLI identities `pqkit-e2e-feepayer` and `pqkit-e2e-ed25519` and the ML-DSA seed files if missing, and funds the fee payer with `stellar keys fund` if it has no account. It uploads the three wasm files, deploys the two verifiers and four accounts, and sends 10 XLM to each account. Steps already in `deployments.json` are skipped; move that file away to start over.
- `run.mjs` writes `results/<scenario>.json` and exits with an error when a transfer fails, or when the negative run does not fail with the verifier error.
- `node --test e2e/testnet/lib.test.mjs`, after `npm run build`, tests the seed folder guard and the negative-run check offline.

## Keys

Stellar secret keys stay in the stellar CLI config. `run.mjs` reads them with `stellar keys secret` to sign and never prints or writes them. `setup.mjs` reads no secret key: it uses `stellar keys public-key`, and the CLI signs with `--source-account`.

The ML-DSA seeds are test keys; do not use them for anything of value. Each scenario has a file `testnet-e2e-<scenario>.json` outside the repository, in `PQKIT_E2E_KEY_DIR` or else a `stellar-pq-kit` folder in the user config directory: `%APPDATA%` on Windows, `~/Library/Application Support` on macOS, `$XDG_CONFIG_HOME` or `~/.config` on Linux.

- A script stops if that folder is inside the repository, comparing real paths with symbolic links and junctions resolved.
- Seed files are created with the `wx` flag, so an existing file is never replaced.
- Before writing a seed file on Windows, `setup.mjs` runs `icacls <folder> /inheritance:r /grant:r *<SID>:(OI)(CI)F` with the SID from `whoami /user`: inherited entries are removed and the current user gets full control of the folder and, by inheritance, its files. For a folder without explicit entries of other users, such as one the script created, `icacls <folder>` then lists only the current user.
- On other systems the folder is created with mode `0o700` and the files with `0o600`. The mode of an existing folder is not changed.

## Results of this run

`deployments.json` and `results/` hold public data only: contract IDs, wasm sha256 and source commits, transaction hashes, simulation results, fees and the diagnostic events of failed transactions, with long hex values in events cut to their first 64 characters. The two OpenZeppelin wasm uploads sent no transaction (the CLI printed "Skipping install because wasm already installed"), so their `upload_txs` is empty and `already_installed` is `true`.

CPU instructions are `cpu_insn` from the `core_metrics` diagnostic event of the landed transaction. Declared instructions are the limit the enforce simulation set; for the negative run, the simulation of the valid entry. Fees are in stroops.

| Scenario | Transaction | Result | CPU instructions | Declared instructions | Fee charged |
| --- | --- | --- | --- | --- | --- |
| `mldsa44` | `ca3a12d5d2280b2d4825cd7f738f772fcfae1d31986624d616e43fad27d7e25f` | SUCCESS | 3591924 | 3775170 | 19648 |
| `mldsa65` | `3811c8273abd0af5329abc8f10aeb418433e6ac1405c4bd796ee0f78830f6c8b` | SUCCESS | 4695661 | 4922797 | 23330 |
| `mldsa87` | `4e09c54b19adc8f063b2731acd1de000dd48c4f561f39d39ed8881a83bd7212f` | SUCCESS | 6458790 | 6756295 | 28144 |
| `hybrid` | `e51ea0d29326b345a2f5d4b8cd339ae2bd139e67143dfcfabd7068313328de41` | SUCCESS | 5953086 | 6244947 | 24486 |
| `negative` | `dab67a5eb7c58c370e4ac9e4e20ab3be4d0946bb419bde420f380869617c6db5` | FAILED | 4450457 | 4922797 | 21544 |

The negative transaction failed with `invoke_host_function` `trapped`. In the diagnostic events, the host's `verify_sig_ml_dsa_65` fails with `Error(Crypto, InvalidInput)` "failed verification", which traps the verifier's `verify` and the account's `__check_auth`, and the Stellar Asset Contract reports `Error(Auth, InvalidAction)`.
