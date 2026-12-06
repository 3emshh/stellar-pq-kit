# stellar-pq-kit

Post-quantum (ML-DSA) signing for Stellar smart accounts.

Status: early development. Testnet only. Nothing here is audited.

## What is here

`contracts/ml-dsa-verifier` is a Soroban verifier contract for OpenZeppelin smart accounts (`Signer::External`). It verifies ML-DSA-44, ML-DSA-65 and ML-DSA-87 signatures with the Protocol 30 host functions (CAP-0087).

- `key_data` is `sha256(public_key)`, 32 bytes.
- `sig_data` is the XDR of a map `{ public_key, signature }`.
- Signers sign the 32-byte auth digest with pure ML-DSA and the context `nido-mldsa-v1`. The context is not final.

TypeScript packages for signing come next.

## Build and test

Needs Rust with the `wasm32v1-none` target and Stellar CLI 30 or newer.

    stellar contract build --locked
    cargo test --locked -- --include-ignored

On Windows: `powershell -ExecutionPolicy Bypass -File tools/test-wasm.ps1`.

## Background

OpenZeppelin/stellar-contracts#1014 proposes an ML-DSA verifier for OpenZeppelin smart accounts.

## AI use

Code, tests and docs in this repository are written with AI assistance (Claude Code), directed by the maintainer.

## License

MIT OR Apache-2.0, at your option. See LICENSE-MIT and LICENSE-APACHE.
