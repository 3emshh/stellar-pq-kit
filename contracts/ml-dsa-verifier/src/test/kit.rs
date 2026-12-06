//! Signatures, `key_data` and `sig_data` made by the TypeScript packages
//! `@stellar-pq-kit/core` and `@stellar-pq-kit/formats` (nido-v1), written by
//! `tools/gen-kit-fixtures.mjs` to `fixtures/kit-fixtures.json`.
//!
//! The contract receives the fixture bytes as they are, so these tests check
//! the TypeScript encodings, not ones rebuilt here.

use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa44, Signature, VerifyingKey};
use serde::Deserialize;
use std::{format, string::String, vec::Vec};

use super::{bytes, commitment, env, host_rejection, native_and_wasm, sig_data, Build};
use crate::CONTEXT;

const FIXTURES: &str = include_str!("../../../../fixtures/kit-fixtures.json");

#[derive(Deserialize)]
struct File {
    script: String,
    message: String,
    context: String,
    fixtures: Vec<Fixture>,
    negative_fixtures: Vec<Fixture>,
}

#[derive(Deserialize)]
struct Fixture {
    scheme: String,
    #[serde(default)]
    case: String,
    #[serde(default)]
    signed_context: String,
    public_key: String,
    signature: String,
    key_data: String,
    sig_data: String,
}

fn hex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("fixture is not hex")
}

fn file() -> File {
    let file: File = serde_json::from_str(FIXTURES).expect("fixture file is not valid JSON");
    assert_eq!(file.script, "tools/gen-kit-fixtures.mjs");
    assert_eq!(hex(&file.context), CONTEXT);
    assert_eq!(hex(&file.message).len(), 32);
    file
}

native_and_wasm!(
    kit_signatures_verify,
    kit_empty_context_signature_fails_in_host
);

fn kit_signatures_verify(build: Build) {
    let file = file();
    let schemes: Vec<&str> = file.fixtures.iter().map(|f| f.scheme.as_str()).collect();
    assert_eq!(schemes, ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87"]);
    for f in &file.fixtures {
        let e = env();
        let result = build.client(&e).try_verify(
            &bytes(&e, &hex(&file.message)),
            &bytes(&e, &hex(&f.key_data)),
            &bytes(&e, &hex(&f.sig_data)),
        );
        assert_eq!(result, Ok(Ok(true)), "{}", f.scheme);
    }
}

fn kit_empty_context_signature_fails_in_host(build: Build) {
    let file = file();
    assert_eq!(file.negative_fixtures.len(), 1);
    let f = &file.negative_fixtures[0];
    assert_eq!(f.case, "empty context");
    assert!(hex(&f.signed_context).is_empty());
    let e = env();
    let result = build.client(&e).try_verify(
        &bytes(&e, &hex(&file.message)),
        &bytes(&e, &hex(&f.key_data)),
        &bytes(&e, &hex(&f.sig_data)),
    );
    let name = format!("{} {}", f.scheme, f.case);
    assert_eq!(host_rejection(&e, result), "failed verification", "{name}");
}

/// The TypeScript `key_data` is the `sha256` the contract checks, and the
/// TypeScript `sig_data` is byte for byte the XDR `SigData::to_xdr` writes.
#[test]
fn kit_key_data_and_sig_data_match_the_contract_types() {
    let file = file();
    for f in file.fixtures.iter().chain(&file.negative_fixtures) {
        let e = env();
        let (public_key, signature) = (hex(&f.public_key), hex(&f.signature));
        let key_data = bytes(&e, &hex(&f.key_data));
        let kit_sig_data = bytes(&e, &hex(&f.sig_data));
        assert_eq!(key_data, commitment(&e, &public_key), "{}", f.scheme);
        assert_eq!(
            kit_sig_data,
            sig_data(&e, &public_key, &signature),
            "{}",
            f.scheme
        );
    }
}

/// The empty context fixture is a valid signature under the empty context,
/// checked with RustCrypto `ml-dsa`.
#[test]
fn kit_empty_context_fixture_verifies_under_the_empty_context() {
    let file = file();
    let f = &file.negative_fixtures[0];
    assert_eq!(f.scheme, "ml-dsa-44");
    let public_key = EncodedVerifyingKey::<MlDsa44>::try_from(&hex(&f.public_key)[..])
        .expect("ML-DSA-44 public key length");
    let signature = EncodedSignature::<MlDsa44>::try_from(&hex(&f.signature)[..])
        .expect("ML-DSA-44 signature length");
    let signature = Signature::<MlDsa44>::decode(&signature).expect("signature decodes");
    let key = VerifyingKey::<MlDsa44>::decode(&public_key);
    assert!(key.verify_with_context(&hex(&file.message), &[], &signature));
}
