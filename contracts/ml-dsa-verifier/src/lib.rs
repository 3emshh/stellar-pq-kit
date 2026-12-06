//! ML-DSA verifier for OpenZeppelin smart accounts. Testnet only; not audited.
//!
//! `verify` takes the arguments an OpenZeppelin smart account passes to an
//! external verifier: `hash` is the 32-byte auth digest, `key_data` is the
//! signer's key bytes and `sig_data` is the signature bytes, all as `Bytes`.
//! Here `key_data` is a 32-byte `sha256` commitment to an ML-DSA public key,
//! and `sig_data` is the XDR encoding of [`SigData`], which carries the public
//! key and the signature. `key_data` is a commitment because OpenZeppelin
//! caps external key data at 256 bytes (`MAX_EXTERNAL_KEY_SIZE`,
//! `packages/accounts/src/smart_account/mod.rs:580` at `stellar-contracts`
//! tag `v0.9.0-rc.1`, commit `1f88887`), and ML-DSA public keys are 1312 to
//! 2592 bytes. This crate does not depend on `stellar-accounts`, so it
//! matches the signatures of `Verifier::verify`, `canonicalize_key` and
//! `batch_canonicalize_key` without implementing the trait.
//! Verification runs in the host through the CAP-0087 functions of
//! `soroban-sdk` 30, using the pure (non-pre-hashed) ML-DSA interface with the
//! context [`CONTEXT`].
//!
//! Signers must sign the 32-byte `hash` itself as the message, with pure
//! `ML-DSA.Sign` (FIPS 204 Algorithm 2, not `HashML-DSA.Sign`) and the
//! context [`CONTEXT`], the 13 ASCII bytes `nido-mldsa-v1`. FIPS 204 makes
//! the empty string the default context, and a signature made with the empty
//! context does not verify here: the host rejects it with
//! `Error(Crypto, InvalidInput)`. The context value is not final.
//!
//! [`SigData`] decoding skips map fields other than `public_key` and
//! `signature` when their keys are `Symbol`s, so one signature has more than
//! one valid `sig_data` encoding. This allows no forgery: `verify` reads only
//! those two fields, so the signature must still verify under the committed
//! public key.
//!
//! # Failures of `verify`
//!
//! Each failure gives this error in the release wasm, which is what a
//! deployed contract runs.
//!
//! * `hash` is not 32 bytes: `Error(Contract, #3120)`,
//!   [`MlDsaVerifierError::HashLengthInvalid`].
//! * The signature is malformed or does not verify:
//!   `Error(Crypto, InvalidInput)`. The diagnostic message is "malformed
//!   signature" when the host cannot decode the signature, for example a
//!   broken hint encoding or a `z` coefficient of at least `gamma1 - beta`,
//!   and "failed verification" when it does not verify for `hash`,
//!   [`CONTEXT`] and the public key.
//! * `sig_data` is not XDR: `Error(Context, ExceededLimit)` when the input
//!   ends early and `Error(Value, InvalidInput)` for other malformed input.
//! * `sig_data` is a map with a key that is not a `Symbol`:
//!   `Error(Value, UnexpectedType)` from the host call that unpacks the map
//!   into [`SigData`], `sparse_map_unpack_to_linear_memory`.
//! * `sig_data` is a map with keys out of order or repeated:
//!   `Error(Object, InvalidInput)` with the message "ScMap was not sorted by
//!   key for conversion to host object".
//! * `key_data` is not 32 bytes: `Error(Contract, #3121)`,
//!   [`MlDsaVerifierError::KeyDataInvalid`].
//! * `sig_data` is XDR of another type, such as `Bytes` or a struct without
//!   `signature`: `Error(Contract, #3122)`,
//!   [`MlDsaVerifierError::SigDataInvalid`].
//!
//! The native build differs in one place. For a map key that is not a
//! `Symbol` it gives `Error(WasmVm, InvalidAction)`, because the SDK unwraps
//! the host error in the contract, and logs the panic message "called
//! `Result::unwrap()` on an `Err` value: HostError: Error(Value,
//! UnexpectedType)".
//!
//! A caller that uses `try_call` sees every failure except the contract
//! errors as `Error(Context, InvalidAction)`, because the host narrows every
//! recoverable non-contract error to that code.
//!
//! # Tests
//!
//! The `verify` tests, the `canonicalize_key` and `batch_canonicalize_key`
//! tests, the noble fixture tests and the Wycheproof run each exist twice, as
//! `native::<name>` and `wasm::<name>`. The cost measurement has
//! `verify_cost_native` and `verify_cost_wasm`. The wasm tests are opt-in:
//! they are ignored by default. Run them with `tools/test-wasm.ps1`, which
//! builds the release wasm with `stellar contract build --locked` and then
//! runs `cargo test --locked -- --include-ignored`. The wasm tests also
//! panic when the wasm is older than any file under `src/`, any workspace
//! `Cargo.toml` or `Cargo.lock`. That file-time check is only a safety net.
#![no_std]

use soroban_sdk::{
    contract, contracterror, contractimpl, contracttype, panic_with_error, xdr::FromXdr, Bytes,
    BytesN, Env, Vec,
};

/// Domain separation context passed to every ML-DSA verification.
pub const CONTEXT: &[u8] = b"nido-mldsa-v1";

pub const ML_DSA_44_PUBLIC_KEY_LEN: u32 = 1312;
pub const ML_DSA_44_SIGNATURE_LEN: u32 = 2420;
pub const ML_DSA_65_PUBLIC_KEY_LEN: u32 = 1952;
pub const ML_DSA_65_SIGNATURE_LEN: u32 = 3309;
pub const ML_DSA_87_PUBLIC_KEY_LEN: u32 = 2592;
pub const ML_DSA_87_SIGNATURE_LEN: u32 = 4627;

/// Length of `hash`, the auth digest a smart account signs.
pub const HASH_LEN: u32 = 32;

/// Length of `key_data`, the `sha256` commitment to a public key.
pub const KEY_DATA_LEN: u32 = 32;

#[contracterror]
#[derive(Copy, Clone, Debug, Eq, PartialEq, PartialOrd, Ord)]
#[repr(u32)]
pub enum MlDsaVerifierError {
    /// `hash` is not [`HASH_LEN`] bytes.
    HashLengthInvalid = 3120,
    /// `key_data` passed to `verify` or `canonicalize_key` is not
    /// [`KEY_DATA_LEN`] bytes.
    KeyDataInvalid = 3121,
    /// `sig_data` does not decode as [`SigData`].
    SigDataInvalid = 3122,
}

/// An encoded ML-DSA public key and a signature made with it. `verify` takes
/// it as XDR inside `Bytes`.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SigData {
    pub public_key: Bytes,
    pub signature: Bytes,
}

#[contract]
pub struct MlDsaVerifier;

#[contractimpl]
impl MlDsaVerifier {
    /// Verifies the signature in `sig_data` over `hash` with the context
    /// [`CONTEXT`].
    ///
    /// `sig_data` is the XDR of [`SigData`]. A public key of 1312, 1952 or
    /// 2592 bytes picks ML-DSA-44, ML-DSA-65 or ML-DSA-87.
    ///
    /// Returns `true` when the signature verifies, and `false` when the public
    /// key length matches no parameter set, the signature length does not
    /// match it, or `key_data` is not `sha256(public_key)`.
    ///
    /// # Panics (release wasm)
    ///
    /// * `Error(Contract, #3120)`: `hash` is not 32 bytes.
    /// * `Error(Crypto, InvalidInput)`: the signature is malformed or does
    ///   not verify (never `false`).
    /// * `Error(Context, ExceededLimit)` or `Error(Value, InvalidInput)`:
    ///   `sig_data` is not XDR.
    /// * `Error(Value, UnexpectedType)`: a `sig_data` map key is not a
    ///   `Symbol`.
    /// * `Error(Object, InvalidInput)`: `sig_data` map keys are out of order
    ///   or repeated.
    /// * `Error(Contract, #3121)`: `key_data` is not 32 bytes.
    /// * `Error(Contract, #3122)`: `sig_data` is XDR of another type.
    ///
    /// Details and native differences: the crate docs in the source, not in
    /// the contract spec.
    pub fn verify(e: &Env, hash: Bytes, key_data: Bytes, sig_data: Bytes) -> bool {
        let Ok(sig_data) = SigData::from_xdr(e, &sig_data) else {
            panic_with_error!(e, MlDsaVerifierError::SigDataInvalid);
        };
        let Ok(key_data) = BytesN::<32>::try_from(&key_data) else {
            panic_with_error!(e, MlDsaVerifierError::KeyDataInvalid);
        };
        if hash.len() != HASH_LEN {
            panic_with_error!(e, MlDsaVerifierError::HashLengthInvalid);
        }
        let crypto = e.crypto();
        let context = Bytes::from_slice(e, CONTEXT);
        match sig_data.public_key.len() {
            ML_DSA_44_PUBLIC_KEY_LEN => {
                let Some((public_key, signature)) = committed::<
                    { ML_DSA_44_PUBLIC_KEY_LEN as usize },
                    { ML_DSA_44_SIGNATURE_LEN as usize },
                >(e, &key_data, &sig_data) else {
                    return false;
                };
                crypto.ml_dsa_44_verify(&public_key, &hash, &signature, &context);
            }
            ML_DSA_65_PUBLIC_KEY_LEN => {
                let Some((public_key, signature)) = committed::<
                    { ML_DSA_65_PUBLIC_KEY_LEN as usize },
                    { ML_DSA_65_SIGNATURE_LEN as usize },
                >(e, &key_data, &sig_data) else {
                    return false;
                };
                crypto.ml_dsa_65_verify(&public_key, &hash, &signature, &context);
            }
            ML_DSA_87_PUBLIC_KEY_LEN => {
                let Some((public_key, signature)) = committed::<
                    { ML_DSA_87_PUBLIC_KEY_LEN as usize },
                    { ML_DSA_87_SIGNATURE_LEN as usize },
                >(e, &key_data, &sig_data) else {
                    return false;
                };
                crypto.ml_dsa_87_verify(&public_key, &hash, &signature, &context);
            }
            _ => return false,
        }
        true
    }

    /// Returns `key_data` unchanged. The `sha256` commitment is already the
    /// canonical identity, because each public key has one encoding: FIPS 204
    /// `pkEncode` (Algorithm 22) after `pkDecode` (Algorithm 23) returns any
    /// byte string of the key length unchanged. The OpenZeppelin "if and only
    /// if" also relies on `sha256` collision resistance.
    ///
    /// # Panics
    ///
    /// * When `key_data` is not [`KEY_DATA_LEN`] bytes, with
    ///   [`MlDsaVerifierError::KeyDataInvalid`].
    pub fn canonicalize_key(e: &Env, key_data: Bytes) -> Bytes {
        if key_data.len() != KEY_DATA_LEN {
            panic_with_error!(e, MlDsaVerifierError::KeyDataInvalid);
        }
        key_data
    }

    /// Canonicalizes a batch of keys with [`Self::canonicalize_key`], keeping
    /// the input order.
    pub fn batch_canonicalize_key(e: &Env, keys_data: Vec<Bytes>) -> Vec<Bytes> {
        Vec::from_iter(e, keys_data.iter().map(|k| Self::canonicalize_key(e, k)))
    }
}

/// Returns the public key and signature as fixed-size bytes, or `None` when
/// the signature is not `S` bytes or `key_data` is not
/// `sha256(sig_data.public_key)`.
fn committed<const P: usize, const S: usize>(
    e: &Env,
    key_data: &BytesN<32>,
    sig_data: &SigData,
) -> Option<(BytesN<P>, BytesN<S>)> {
    let public_key = BytesN::<P>::try_from(&sig_data.public_key).ok()?;
    let signature = BytesN::<S>::try_from(&sig_data.signature).ok()?;
    let commitment = e.crypto().sha256(&sig_data.public_key).to_bytes();
    (commitment == *key_data).then_some((public_key, signature))
}

#[cfg(test)]
extern crate std;

#[cfg(test)]
mod test;
