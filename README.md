# stellar-pq-kit

Post-quantum (ML-DSA) signing for Stellar smart accounts.

Status: early development. Testnet only. Nothing here is audited.

## What is here

`contracts/ml-dsa-verifier` is a Soroban verifier contract for OpenZeppelin smart accounts (`Signer::External`). It verifies ML-DSA-44, ML-DSA-65 and ML-DSA-87 signatures with the Protocol 30 host functions (CAP-0087).

- `key_data` is `sha256(public_key)`, 32 bytes.
- `sig_data` is the XDR of a map `{ public_key, signature }`.
- Signers sign the 32-byte auth digest with pure ML-DSA and the context `nido-mldsa-v1`. The context is not final.

`packages/core` (`@stellar-pq-kit/core`) creates ML-DSA keys, signs and verifies in TypeScript.

`packages/formats` (`@stellar-pq-kit/formats`) has the nido-v1 profile: the context, `key_data` and `sig_data` this contract expects.

`packages/oz` (`@stellar-pq-kit/oz`) signs OpenZeppelin smart account auth entries with ML-DSA through smart-account-kit 0.11.0. It supports smart accounts whose digest scheme is `preimage-v1` in smart-account-kit's terms, and smart-account-kit refuses smart-account mutations (`execute`, `upgrade`, signer, rule and policy changes) on this path.

The packages use `@noble/post-quantum`, which says it has not been independently audited and does not claim constant-time execution.

## Build and test

Needs Rust 1.100.1 with the `wasm32v1-none` target, as `rust-toolchain.toml` pins it, and Stellar CLI 30 or newer.

    stellar contract build --locked
    cargo test --locked -- --include-ignored

On Windows: `powershell -ExecutionPolicy Bypass -File tools/test-wasm.ps1`.

`@stellar-pq-kit/core` needs Node.js 20.19.0 or newer. `@stellar-pq-kit/formats`, `@stellar-pq-kit/oz` and the workspace scripts need Node.js 22.12.0 or newer.

    npm ci
    npm run build
    npm test

`npm run fixtures:kit` and `npm run fixtures:oz-digest` rewrite `fixtures/kit-fixtures.json` and `fixtures/oz-digest-fixtures.json`, and `npm ci --ignore-scripts && npm run fixtures` in `tools/` rewrites `fixtures/noble-fixtures.json`. The contract tests read these files, and CI fails when one of them changes.

## Background

OpenZeppelin/stellar-contracts#1014 proposes an ML-DSA verifier for OpenZeppelin smart accounts.

## AI use

Code, tests and docs in this repository are written with AI assistance (Claude Code), directed by the maintainer.

## License

MIT OR Apache-2.0, at your option. See LICENSE-MIT and LICENSE-APACHE.
