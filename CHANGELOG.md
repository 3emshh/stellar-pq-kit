# Changelog

## 0.1.0 - 2026-12-06

Testnet only. Nothing here is audited. The ML-DSA context `nido-mldsa-v1` is not final.

### Contract

- `contracts/ml-dsa-verifier`: a Soroban verifier contract for OpenZeppelin smart accounts (`Signer::External`). It verifies ML-DSA-44, ML-DSA-65 and ML-DSA-87 signatures with the Protocol 30 host functions (CAP-0087).
- `verify(hash, key_data, sig_data)`: `key_data` is `sha256(public_key)`, `sig_data` is the XDR of a map `{ public_key, signature }`, and the signature is pure ML-DSA over the 32-byte `hash` with the context `nido-mldsa-v1`.
- `canonicalize_key` and `batch_canonicalize_key` for 32-byte `key_data`.
- Deployed on testnet as `CBDSOXALUOKV4YJOIXAWUNOSEMJQ5IGK75QO23NSVPOZXS5FHEG4MNFZ`. Its wasm has the same sha256 as the release build of this version, `065390d402cfe2244758f44ff9c19b2ee399db3c6ce3efe5b028125e0ed77510`.

### TypeScript packages

The packages are marked `private` and are not published to npm.

- `@stellar-pq-kit/core`: ML-DSA keys, signing and verification on `@noble/post-quantum` 0.7.1. Pure ML-DSA only, with an explicit context on every call. Signing is hedged by default and deterministic on request.
- `@stellar-pq-kit/formats`: the nido-v1 profile, which builds the `key_data` and `sig_data` the contract expects and reads `sig_data` back.
- `@stellar-pq-kit/oz`: `signOzEntry` signs OpenZeppelin smart account auth entries with ML-DSA keys through `smart-account-kit` 0.11.0, for the `preimage-v1` digest scheme only. It verifies each ML-DSA signature before it encodes it, and takes extra signers such as an Ed25519 signer.

### Tests and docs

- Contract tests run natively and against the release wasm, with a subset of the Wycheproof ML-DSA verify vectors and fixtures from `@noble/post-quantum`, the TypeScript packages and `smart-account-kit`. See CONFORMANCE.md.
- VERIFICATION.md lists each component the kit relies on, and what is tested and what is trusted.
- `e2e/testnet/` deploys OpenZeppelin smart accounts with the verifier on testnet and signs native XLM transfers with `signOzEntry`: one account each for ML-DSA-44, ML-DSA-65 and ML-DSA-87, one hybrid account with an Ed25519 key and an ML-DSA-65 key, and a negative run with a changed signature that must fail.
- CI checks formatting, clippy, the wasm build, the Rust and TypeScript tests, and that the fixture files match their scripts. Actions are pinned to commits and Rust to 1.100.1.
