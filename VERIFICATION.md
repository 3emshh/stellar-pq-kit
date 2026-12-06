# Verification manifest v0

One row per component the kit relies on. Testnet only; nothing here is audited.

- **Version**: from `Cargo.lock`, `package-lock.json` or `tools/package-lock.json`, unless the row says otherwise.
- **Proven**: a formal proof that exists for that exact component, version and platform. `none` means we know of none: the installed README of each third-party package names no formal proof.
- **Tested**: the tests in this repository that check the component. [CONFORMANCE.md](CONFORMANCE.md) describes the vector sets.
- **Trusted**: what we rely on without checking it ourselves.

| Component | Version | Platform | Proven | Tested | Trusted |
| --- | --- | --- | --- | --- | --- |
| `@noble/post-quantum` | 0.7.1 | Node.js; the tests run on Node.js 22 in CI and 24.11.1 locally | none | Wycheproof subset and noble fixtures in `packages/core/test/core.test.ts`; its signatures verify in the Soroban host in `noble.rs` and `kit.rs` | Key generation and signing: no external vectors check them. Side channels, see the quotes below. |
| `@noble/hashes` | 2.4.0 | Node.js | none | `keyData is the sha256 of the public key` in `packages/formats/test/nido-v1.test.ts` compares with `node:crypto`; `kit_key_data_and_sig_data_match_the_contract_types` compares with the host's sha256 | sha256 and the byte helpers `core` and `formats` use. |
| Soroban host ML-DSA functions (`verify_sig_ml_dsa_44`, `_65`, `_87`) | soroban-env-host 30.0.1 in the tests; testnet: not checked | Native test host in `cargo test` (Windows locally, Linux in CI); testnet: the host of the network's stellar-core | none | Wycheproof subset through the host in `wycheproof.rs`; `verify.rs`, `noble.rs`, `kit.rs`, native and wasm | That testnet runs host code that behaves like soroban-env-host 30.0.1 for these functions, and the host's metering. |
| RustCrypto `ml-dsa` (behind the host functions) | 0.1.2 | Rust, inside the host | none | Through the host tests above; `kit_empty_context_fixture_verifies_under_the_empty_context` calls it directly | Verification for every input the vectors do not cover. Its README says it was never independently audited. |
| `soroban-sdk` | 30.0.0 | Rust, contract build and tests | none | Indirectly, by every contract test | Contract code generation, `SigData` XDR decoding and the client the tests use. |
| `ml-dsa-verifier` contract | 0.1.0 (`Cargo.toml`) | Soroban, `wasm32v1-none`, built with Rust 1.100.1 and Stellar CLI 30.0.1; deployed on testnet | none | All tests in `contracts/ml-dsa-verifier/src/test/`, native and against the release wasm; the testnet run in `e2e/testnet/` | The build tools. The release wasm built at this commit has sha256 `065390d402cfe2244758f44ff9c19b2ee399db3c6ce3efe5b028125e0ed77510`, the one `e2e/testnet/deployments.json` records for the deployed contract. |
| `@stellar-pq-kit/core` | 0.1.0 | Node.js 20.19.0 or newer (`engines`) | none | `packages/core/test/core.test.ts` | `@noble/post-quantum` and `@noble/hashes`. |
| `@stellar-pq-kit/formats` | 0.1.0 | Node.js 22.12.0 or newer (`engines`) | none | `packages/formats/test/nido-v1.test.ts`; `kit.rs` checks its `key_data` and `sig_data` against the contract | `@stellar/stellar-sdk` for XDR, `@noble/hashes` for sha256. |
| `@stellar-pq-kit/oz` | 0.1.0 | Node.js 22.12.0 or newer (`engines`) | none | `packages/oz/test/oz.test.ts`; the testnet run in `e2e/testnet/` | `smart-account-kit` for the auth digest, the auth payload and the refusal of smart-account mutations. |
| `smart-account-kit` | 0.11.0 | Node.js | none | `smart_account_kit_preimage_v1_digest_matches_openzeppelin` in `oz_digest.rs` checks its signature payload against the host's rules and its `preimage-v1` digest against OpenZeppelin's struct; `packages/oz/test/oz.test.ts`; the testnet run | Everything else it does, such as the auth payload encoding and the checks in `signAuthEntryWithSigners`. Its README calls it unaudited integration software. |
| `@stellar/stellar-sdk` | 17.5.0 | Node.js | none | `encodeSigData writes the SigData map byte for byte` in `nido-v1.test.ts`; `kit_key_data_and_sig_data_match_the_contract_types` compares its `sig_data` with the contract's XDR | XDR encoding and decoding of auth entries, the RPC client in the testnet scripts. |
| OpenZeppelin stellar-contracts | v0.9.0-rc.1, commit `1f88887cacd8b4788226db406dbee32527293858` (`e2e/testnet/build-wasm.mjs`) | Soroban; `multisig-account-example` and `multisig-ed25519-verifier-example` deployed on testnet | none | Its `AuthDigestPreimage` is copied into `oz_digest.rs`; the account runs only in the testnet run | `__check_auth` of the smart account and the Ed25519 verifier. |

## Quotes from installed READMEs

`@noble/post-quantum` 0.7.1, `node_modules/@noble/post-quantum/README.md`, section "Security":

> The library has not been independently audited yet.
>
> - at version 0.6.1, in Apr 2026, it was audited by ourselves (self-audited)

Same file, section "Constant-timeness":

> This pure JavaScript implementation does not claim constant-time execution. JavaScript engines,
> JIT compilers, garbage collection, floating-point operations and `bigint` arithmetic do not offer
> the execution guarantees needed for a formal constant-time claim.

> - ML-DSA signing uses rejection loops, early-exit norm checks and conditional arithmetic whose
>   execution depends on secret-key and per-signature state. Fresh randomized signing is the default,
>   but it does not turn the implementation into a constant-time one.

`@noble/hashes` 2.4.0, `node_modules/@noble/hashes/README.md`, section "Security":

> - at version 1.0.0, in Jan 2022, independently, by [Cure53](https://cure53.de)

RustCrypto `ml-dsa` 0.1.2, `README.md` of the crate:

> The implementation contained in this crate has never been independently audited!

`smart-account-kit` 0.11.0, `node_modules/smart-account-kit/README.md`:

> This SDK, demo, relayer proxy, and indexer integration have not received an independent third-party security audit.
