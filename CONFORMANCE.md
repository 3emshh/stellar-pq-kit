# Conformance v0

The test vector sets in this repository, what each one checks, and which implementation runs it. Testnet only; nothing here is audited.

## Run everything

From the repository root, with Rust 1.100.1 (`wasm32v1-none`), Stellar CLI 30 and Node.js 22.12.0 or newer:

    npm ci
    npm run conformance

It runs `stellar contract build --locked` (builds the release wasm), `cargo test --locked -- --include-ignored` (Rust tests against the native contract and that wasm) and `npm test` (builds and tests the TypeScript packages).

To check that the fixture files still match their scripts in `tools/`, as CI does:

    npm run fixtures:kit
    npm run fixtures:oz-digest
    (cd tools && npm ci --ignore-scripts && npm run fixtures)
    git diff --exit-code fixtures/

## Vector sets

| Set | Files | Source | License |
| --- | --- | --- | --- |
| Wycheproof ML-DSA verify, subset | `vectors/mldsa_{44,65,87}_verify_test.json` | C2SP/wycheproof commit `c0cfeee0654850a5f407628a00381e6e685227cd`, cut by `tools/wycheproof-subset.py`; see `vectors/SOURCE.md` | Apache-2.0 (Wycheproof) |
| noble fixtures | `fixtures/noble-fixtures.json` | `tools/gen-noble-fixtures.mjs` with `@noble/post-quantum` 0.7.1 | MIT OR Apache-2.0 (this repository) |
| kit fixtures | `fixtures/kit-fixtures.json` | `tools/gen-kit-fixtures.mjs` with `@stellar-pq-kit/core` 0.1.0 and `@stellar-pq-kit/formats` 0.1.0, on `@noble/post-quantum` 0.7.1 and `@stellar/stellar-sdk` 17.5.0 | MIT OR Apache-2.0 (this repository) |
| OpenZeppelin digest fixtures | `fixtures/oz-digest-fixtures.json` | `tools/gen-oz-digest-fixtures.mjs` with `smart-account-kit` 0.11.0 and `@stellar/stellar-sdk` 17.5.0 | MIT OR Apache-2.0 (this repository) |

Rust tests are in `contracts/ml-dsa-verifier/src/test/`, TypeScript tests in `packages/*/test/`.

### Wycheproof subset

The first 4 tests (by `tcId`) of every distinct flag set in each upstream file, so every flag is covered: ML-DSA-44 50 of 180 (20 valid, 30 invalid), ML-DSA-65 50 of 210 (20 valid, 30 invalid), ML-DSA-87 52 of 241 (21 valid, 31 invalid).

- `wycheproof.rs`, `native::` and `wasm::wycheproof_vectors`: a test contract sends each vector with its own message and context to the host (`e.crypto().ml_dsa_{44,65,87}_verify`, soroban-sdk 30.0.0). Valid ones must verify, invalid ones must be rejected. Each vector then goes through `verify`, whose fixed context `nido-mldsa-v1` no vector uses, so the test expects `false` or the host error the first path predicts.
- `core.test.ts`, `Wycheproof vectors: valid ones verify, invalid ones do not`: each vector goes to `verify` of `@stellar-pq-kit/core`, which calls `@noble/post-quantum`.

The host functions in soroban-env-host 30.0.1 wrap RustCrypto `ml-dsa` (0.1.2 in `Cargo.lock`), so the vectors check two independent implementations.

### noble fixtures

Keys from seeds of 32 copies of the variant number. Per parameter set: a deterministic and a hedged signature (fixed randomness, 32 bytes of `0xa5`) under `nido-mldsa-v1`, and two negative signatures, one under the empty context and one over another message.

- `noble.rs`, native and wasm: `noble_signatures_verify` expects `true`; `noble_negative_signatures_fail_in_host` expects "failed verification".
- `core.test.ts`: `every noble fixture verifies`, `no negative noble fixture verifies for its message under the contract context`, and `keys and deterministic signatures match the noble fixtures`, which regenerates keys and deterministic signatures with `@stellar-pq-kit/core`.

### kit fixtures

One signature per parameter set from `@stellar-pq-kit/core`, with the nido-v1 `key_data` and `sig_data` from `@stellar-pq-kit/formats`, and one ML-DSA-44 signature under the empty context. Only the Rust tests read it.

- `kit.rs`, native and wasm: `kit_signatures_verify` passes the fixture bytes to `verify` unchanged and expects `true`; `kit_empty_context_signature_fails_in_host` expects "failed verification".
- `kit.rs`, native only: `kit_key_data_and_sig_data_match_the_contract_types` checks that `key_data` is the sha256 of the public key and `sig_data` is byte for byte the XDR of the contract's `SigData`. `kit_empty_context_fixture_verifies_under_the_empty_context` checks the empty context signature with RustCrypto `ml-dsa` directly.

### OpenZeppelin digest fixtures

Seven `transfer` auth entries on the testnet passphrase, five with V1 (`address`) and two with V2 (`address_v2`) credentials, with the signature payload and `preimage-v1` auth digest `smart-account-kit` computed.

- `oz_digest.rs`, native only, `smart_account_kit_preimage_v1_digest_matches_openzeppelin`: rebuilds the payload as soroban-env-host 30.0.1 does and the digest from a copy of OpenZeppelin's `AuthDigestPreimage` (stellar-contracts v0.9.0-rc.1, commit `1f88887`). Both must equal the fixture.
- `oz.test.ts` does not read it. It computes the expected digest with `smart-account-kit` itself.

## Not covered in v0

- The full Wycheproof verify files: v0 keeps 152 of 631 tests.
- The Wycheproof signing files (`mldsa_*_sign_seed_test.json`, `mldsa_*_sign_noseed_test.json`, same commit). Key generation and signing in `@stellar-pq-kit/core` are checked only against `@noble/post-quantum`, which it wraps, and by RustCrypto `ml-dsa` verification in the host.
- NIST ACVP vectors for ML-DSA.
- HashML-DSA. The contract and `@stellar-pq-kit/core` use pure ML-DSA only.
- ML-DSA signer formats other than nido-v1.
- The `legacy-concat` digest scheme, which `signOzEntry` refuses, and auth entries with delegates, which `smart-account-kit` 0.11.0 refuses to sign.
- An OpenZeppelin account running `__check_auth` in a test. It runs only in `e2e/testnet/`.
- The Soroban host on testnet. The tests use soroban-env-host 30.0.1 from `Cargo.lock`; the testnet version is not checked.
