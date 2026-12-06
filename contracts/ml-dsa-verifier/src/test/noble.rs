//! Signatures made by `@noble/post-quantum`, written by
//! `tools/gen-noble-fixtures.mjs` to `fixtures/noble-fixtures.json`.
//!
//! Each test runs against the native contract and, ignored by default,
//! against the release wasm. See [`super::native_and_wasm`].

use serde::Deserialize;
use std::{format, string::String, vec::Vec};

use super::{bytes, commitment, env, host_rejection, native_and_wasm, sig_data, Build};
use crate::CONTEXT;

const FIXTURES: &str = include_str!("../../../../fixtures/noble-fixtures.json");

#[derive(Deserialize)]
struct File {
    generator: String,
    fixtures: Vec<Fixture>,
    negative_fixtures: Vec<NegativeFixture>,
}

#[derive(Deserialize)]
struct Fixture {
    variant: u32,
    signing: String,
    public_key: String,
    message: String,
    signature: String,
    context: String,
}

/// A signature over `signed_message` under `signed_context`, which the
/// contract receives with `message` as `hash`.
#[derive(Deserialize)]
struct NegativeFixture {
    variant: u32,
    case: String,
    public_key: String,
    message: String,
    signature: String,
    signed_message: String,
    signed_context: String,
}

fn hex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("fixture is not hex")
}

native_and_wasm!(
    noble_signatures_verify,
    noble_negative_signatures_fail_in_host
);

fn noble_signatures_verify(build: Build) {
    let file: File = serde_json::from_str(FIXTURES).expect("fixture file is not valid JSON");
    assert_eq!(file.generator, "@noble/post-quantum 0.7.1");
    assert_eq!(file.fixtures.len(), 6);
    for f in &file.fixtures {
        assert_eq!(hex(&f.context), CONTEXT, "{} {}", f.variant, f.signing);
        let e = env();
        let public_key = hex(&f.public_key);
        let result = build.client(&e).try_verify(
            &bytes(&e, &hex(&f.message)),
            &commitment(&e, &public_key),
            &sig_data(&e, &public_key, &hex(&f.signature)),
        );
        assert_eq!(result, Ok(Ok(true)), "ML-DSA-{} {}", f.variant, f.signing);
    }
}

fn noble_negative_signatures_fail_in_host(build: Build) {
    let file: File = serde_json::from_str(FIXTURES).expect("fixture file is not valid JSON");
    assert_eq!(file.generator, "@noble/post-quantum 0.7.1");
    assert_eq!(file.negative_fixtures.len(), 6);
    for f in &file.negative_fixtures {
        let name = format!("ML-DSA-{} {}", f.variant, f.case);
        let (message, signed_message) = (hex(&f.message), hex(&f.signed_message));
        let signed_context = hex(&f.signed_context);
        match f.case.as_str() {
            "empty context" => {
                assert_eq!(signed_message, message, "{name}");
                assert!(signed_context.is_empty(), "{name}");
            }
            "other message" => {
                assert_ne!(signed_message, message, "{name}");
                assert_eq!(signed_message.len(), 32, "{name}");
                assert_eq!(signed_context, CONTEXT, "{name}");
            }
            other => panic!("unknown case {other}"),
        }
        let e = env();
        let public_key = hex(&f.public_key);
        let result = build.client(&e).try_verify(
            &bytes(&e, &message),
            &commitment(&e, &public_key),
            &sig_data(&e, &public_key, &hex(&f.signature)),
        );
        assert_eq!(host_rejection(&e, result), "failed verification", "{name}");
    }
}
