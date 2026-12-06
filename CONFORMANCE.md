# Conformance v0

This file lists the test vector sets in this repository, what each one checks, and which implementation runs it. Testnet only; nothing here is audited.

## Run everything

From the repository root, with the tools from the README (Rust 1.100.1 with `wasm32v1-none`, Stellar CLI 30, Node.js 22.12.0 or newer):

    npm ci
    npm run conformance

`npm run conformance` runs, in order:

1. `stellar contract build --locked`, which builds the release wasm of the verifier contract.
2. `cargo test --locked -- --include-ignored`, which runs the Rust tests against the native contract and against that release wasm.
3. `npm test`, which builds the TypeScript packages and runs their tests.

The fixture files below are written by scripts in `tools/`. To check that a fixture file still matches its script, run the script and then `git diff --exit-code fixtures/`, as CI does:

    npm run fixtures:kit
    npm run fixtures:oz-digest
    (cd tools && npm ci --ignore-scripts && npm run fixtures)
    git diff --exit-code fixtures/

## Vector sets

| Set | Files | Source | License |
| --- | --- | --- | --- |
| Wycheproof ML-DSA verify, subset | `vectors/mldsa_44_verify_test.json`, `vectors/mldsa_65_verify_test.json`, `vectors/mldsa_87_verify_test.json` | C2SP/wycheproof commit `c0cfeee0654850a5f407628a00381e6e685227cd`, cut by `tools/wycheproof-subset.py`; see `vectors/SOURCE.md` | Apache-2.0 (Wycheproof) |
| noble fixtures | `fixtures/noble-fixtures.json` | written by `tools/gen-noble-fixtures.mjs` with `@noble/post-quantum` 0.7.1 | MIT OR Apache-2.0 (this repository) |
| kit fixtures | `fixtures/kit-fixtures.json` | written by `tools/gen-kit-fixtures.mjs` with `@stellar-pq-kit/core` 0.1.0 and `@stellar-pq-kit/formats` 0.1.0, on `@noble/post-quantum` 0.7.1 and `@stellar/stellar-sdk` 17.5.0 | MIT OR Apache-2.0 (this repository) |
| OpenZeppelin digest fixtures | `fixtures/oz-digest-fixtures.json` | written by `tools/gen-oz-digest-fixtures.mjs` with `smart-account-kit` 0.11.0 and `@stellar/stellar-sdk` 17.5.0 | MIT OR Apache-2.0 (this repository) |

### Wycheproof ML-DSA verify, subset

The subset keeps the first 4 tests (by `tcId`) of every distinct set of flags in each upstream file, so every flag is still covered. It has 50 of 180 tests for ML-DSA-44 (20 valid, 30 invalid), 50 of 210 for ML-DSA-65 (20 valid, 30 invalid) and 52 of 241 for ML-DSA-87 (21 valid, 31 invalid).

- Rust, `test::wycheproof::native::wycheproof_vectors` and `test::wycheproof::wasm::wycheproof_vectors` (`contracts/ml-dsa-verifier/src/test/wycheproof.rs`): each vector goes to the Soroban host's ML-DSA verification (`e.crypto().ml_dsa_44_verify`, `ml_dsa_65_verify` or `ml_dsa_87_verify` in soroban-sdk 30.0.0) with its own message and context, through a test contract compiled into the test binary. Valid vectors must verify and invalid ones must be rejected. Each vector also goes through the verifier's `verify`, natively in one test and in the release wasm in the other. `verify` always uses the context `nido-mldsa-v1`, which no vector uses, so no vector verifies there; the test checks that `verify` returns `false` or the host error the host function path predicts.
- TypeScript, `Wycheproof vectors: valid ones verify, invalid ones do not` (`packages/core/test/core.test.ts`): each vector goes to `verify` of `@stellar-pq-kit/core`, which calls `@noble/post-quantum`.

The host functions in the Rust tests come from soroban-env-host 30.0.1, which wraps the RustCrypto `ml-dsa` crate (0.1.2 in `Cargo.lock`). So the same vectors check two independent ML-DSA implementations: RustCrypto `ml-dsa` and `@noble/post-quantum`.

### noble fixtures

Keys from seeds of 32 copies of the variant number. Six signatures under the context `nido-mldsa-v1`: for each parameter set one deterministic and one hedged with fixed randomness (32 bytes of `0xa5`). Six negative signatures: for each parameter set one under the empty context and one over another message.

- Rust, native and wasm (`contracts/ml-dsa-verifier/src/test/noble.rs`): `noble_signatures_verify` checks that `verify` returns `true` for each signature. `noble_negative_signatures_fail_in_host` checks that each negative signature fails in the host with "failed verification".
- TypeScript (`packages/core/test/core.test.ts`): `every noble fixture verifies`, `no negative noble fixture verifies for its message under the contract context`, and `keys and deterministic signatures match the noble fixtures`, which regenerates the keys and deterministic signatures with `@stellar-pq-kit/core`.

### kit fixtures

One signature per parameter set from `@stellar-pq-kit/core`, with the `key_data` and `sig_data` that the nido-v1 profile of `@stellar-pq-kit/formats` writes, and one ML-DSA-44 signature under the empty context.

- Rust, native and wasm (`contracts/ml-dsa-verifier/src/test/kit.rs`): `kit_signatures_verify` passes the fixture `key_data` and `sig_data` bytes to `verify` as they are and expects `true`. `kit_empty_context_signature_fails_in_host` expects "failed verification".
- Rust, native only: `kit_key_data_and_sig_data_match_the_contract_types` checks that the TypeScript `key_data` is the sha256 of the public key and that the TypeScript `sig_data` is byte for byte the XDR of the contract's `SigData`. `kit_empty_context_fixture_verifies_under_the_empty_context` checks the empty context signature with RustCrypto `ml-dsa` directly.
- The TypeScript tests do not read this file.

### OpenZeppelin digest fixtures

Seven auth entries for a `transfer` call: five with V1 (`address`) credentials and two with V2 (`address_v2`) credentials, on the testnet passphrase. For each, `smart-account-kit` computed the signature payload and the `preimage-v1` auth digest.

- Rust, native only, `smart_account_kit_preimage_v1_digest_matches_openzeppelin` (`contracts/ml-dsa-verifier/src/test/oz_digest.rs`): rebuilds the signature payload from the entry as soroban-env-host 30.0.1 does, and the auth digest from a copy of OpenZeppelin's `AuthDigestPreimage` (stellar-contracts v0.9.0-rc.1, commit `1f88887`). Both must equal the fixture.
- The TypeScript tests in `packages/oz/test/oz.test.ts` do not read this file. They compute the expected digest with `smart-account-kit` itself.

## Not covered in v0

- The full Wycheproof ML-DSA verify files: v0 keeps 152 of 631 tests.
- The Wycheproof ML-DSA signing files (`mldsa_*_sign_seed_test.json` and `mldsa_*_sign_noseed_test.json` at the same commit). Key generation and signing in `@stellar-pq-kit/core` are checked only against `@noble/post-quantum`, the library it wraps, and against verification by RustCrypto `ml-dsa` in the host.
- NIST ACVP vectors for ML-DSA.
- HashML-DSA. The contract and `@stellar-pq-kit/core` use pure ML-DSA only.
- Other formats for ML-DSA signers on Stellar. Only the nido-v1 `key_data` and `sig_data` of this contract are tested.
- The `legacy-concat` digest scheme of `smart-account-kit` and auth entries with delegates. `signOzEntry` refuses the first, and `smart-account-kit` 0.11.0 refuses to sign the second.
- An OpenZeppelin smart account running `__check_auth` in a test. The Rust tests check the digest only; the account contract runs only in the testnet run in `e2e/testnet/`.
- The Soroban host on testnet. The tests run soroban-env-host 30.0.1 from `Cargo.lock`; the version testnet runs is not checked here.
