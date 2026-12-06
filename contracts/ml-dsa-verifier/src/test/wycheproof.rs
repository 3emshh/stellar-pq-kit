//! A subset of the Wycheproof ML-DSA verify vectors, see `vectors/SOURCE.md`.
//!
//! Every vector runs twice, in separate environments.
//!
//! 1. Through [`Harness`], which calls the host function with the vector's own
//!    message and context. This checks the vector's expected result: valid
//!    vectors verify and invalid ones are rejected.
//! 2. Through `verify`, natively and against the release wasm. `verify` only
//!    takes a 32-byte `hash` and always uses [`crate::CONTEXT`], which no
//!    vector uses, so no vector can verify here, valid ones included. The
//!    expected outcome follows from the harness: `false` when the lengths fit
//!    no parameter set, "malformed signature" when the host rejected the
//!    signature encoding (it decodes the signature before it reads the
//!    message or context), and "failed verification" for every other vector.

use serde::Deserialize;
use soroban_sdk::{contract, contractimpl, Bytes, BytesN, Env};
use std::{collections::BTreeMap, format, println, string::String, vec::Vec};

use super::{bytes, commitment, env, host_rejection, native_and_wasm, sig_data, Build, HASH};
use crate::{
    ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN, ML_DSA_65_PUBLIC_KEY_LEN,
    ML_DSA_65_SIGNATURE_LEN, ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SIGNATURE_LEN,
};

/// Calls the ML-DSA host functions directly, with any context.
#[contract]
struct Harness;

#[contractimpl]
impl Harness {
    pub fn verify_44(e: Env, pk: BytesN<1312>, msg: Bytes, sig: BytesN<2420>, ctx: Bytes) {
        e.crypto().ml_dsa_44_verify(&pk, &msg, &sig, &ctx);
    }

    pub fn verify_65(e: Env, pk: BytesN<1952>, msg: Bytes, sig: BytesN<3309>, ctx: Bytes) {
        e.crypto().ml_dsa_65_verify(&pk, &msg, &sig, &ctx);
    }

    pub fn verify_87(e: Env, pk: BytesN<2592>, msg: Bytes, sig: BytesN<4627>, ctx: Bytes) {
        e.crypto().ml_dsa_87_verify(&pk, &msg, &sig, &ctx);
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct File {
    algorithm: String,
    number_of_tests: usize,
    test_groups: Vec<Group>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Group {
    public_key: String,
    tests: Vec<Vector>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Vector {
    tc_id: u32,
    msg: String,
    sig: String,
    result: String,
    #[serde(default)]
    ctx: String,
}

#[derive(Default)]
struct Counts {
    valid_pass: usize,
    valid_fail: usize,
    invalid_pass: usize,
    invalid_fail: usize,
    to_host: usize,
    rejected_by_length: usize,
    host_messages: BTreeMap<String, usize>,
    verify_outcomes: BTreeMap<String, usize>,
    failures: Vec<String>,
}

fn hex(s: &str) -> Vec<u8> {
    hex::decode(s).expect("vector is not hex")
}

/// Runs one vector through the harness. Returns `None` when the lengths fit
/// no parameter set, `Some(Ok(()))` when it verified, and the host's error
/// message when it did not.
fn harness_verifies(
    e: &Env,
    pk: &[u8],
    msg: &[u8],
    sig: &[u8],
    ctx: &[u8],
) -> Option<Result<(), String>> {
    let h = HarnessClient::new(e, &e.register(Harness, ()));
    let (msg, ctx) = (bytes(e, msg), bytes(e, ctx));
    let result = match (pk.len() as u32, sig.len() as u32) {
        (ML_DSA_44_PUBLIC_KEY_LEN, ML_DSA_44_SIGNATURE_LEN) => h.try_verify_44(
            &BytesN::from_array(e, pk.try_into().unwrap()),
            &msg,
            &BytesN::from_array(e, sig.try_into().unwrap()),
            &ctx,
        ),
        (ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SIGNATURE_LEN) => h.try_verify_65(
            &BytesN::from_array(e, pk.try_into().unwrap()),
            &msg,
            &BytesN::from_array(e, sig.try_into().unwrap()),
            &ctx,
        ),
        (ML_DSA_87_PUBLIC_KEY_LEN, ML_DSA_87_SIGNATURE_LEN) => h.try_verify_87(
            &BytesN::from_array(e, pk.try_into().unwrap()),
            &msg,
            &BytesN::from_array(e, sig.try_into().unwrap()),
            &ctx,
        ),
        _ => return None,
    };
    match result {
        Ok(Ok(())) => Some(Ok(())),
        other => Some(Err(host_rejection(e, other))),
    }
}

/// What `verify` must do with a vector, given the harness outcome.
fn expected_from_verify(harness: &Option<Result<(), String>>) -> &'static str {
    match harness {
        None => "false",
        Some(Err(m)) if m == "malformed signature" => "malformed signature",
        Some(_) => "failed verification",
    }
}

/// Runs one vector through `verify` with [`HASH`], and returns `"false"` or
/// the host's error message.
fn verify_outcome(build: Build, pk: &[u8], sig: &[u8]) -> String {
    let e = env();
    e.cost_estimate().budget().reset_unlimited();
    let result = build.client(&e).try_verify(
        &bytes(&e, &HASH),
        &commitment(&e, pk),
        &sig_data(&e, pk, sig),
    );
    match result {
        Ok(Ok(false)) => "false".into(),
        other => host_rejection(&e, other),
    }
}

fn run(name: &str, json: &str, expected_algorithm: &str, build: Build) -> Counts {
    let file: File = serde_json::from_str(json).expect("vector file is not valid JSON");
    assert_eq!(file.algorithm, expected_algorithm);
    let mut counts = Counts::default();
    let mut seen = 0;
    for group in &file.test_groups {
        let pk = hex(&group.public_key);
        for v in &group.tests {
            seen += 1;
            let e = env();
            e.cost_estimate().budget().reset_unlimited();
            let (msg, sig, ctx) = (hex(&v.msg), hex(&v.sig), hex(&v.ctx));
            let harness = harness_verifies(&e, &pk, &msg, &sig, &ctx);
            let verified = match &harness {
                Some(outcome) => {
                    counts.to_host += 1;
                    if let Err(message) = outcome {
                        *counts.host_messages.entry(message.clone()).or_default() += 1;
                    }
                    outcome.is_ok()
                }
                None => {
                    counts.rejected_by_length += 1;
                    false
                }
            };
            let outcome = verify_outcome(build, &pk, &sig);
            assert_eq!(
                outcome,
                expected_from_verify(&harness),
                "{name} tcId {} through verify",
                v.tc_id
            );
            *counts.verify_outcomes.entry(outcome).or_default() += 1;
            match (v.result.as_str(), verified) {
                ("valid", true) => counts.valid_pass += 1,
                ("invalid", false) => counts.invalid_pass += 1,
                ("valid", false) => {
                    counts.valid_fail += 1;
                    counts
                        .failures
                        .push(format!("{name} tcId {} valid, rejected", v.tc_id));
                }
                ("invalid", true) => {
                    counts.invalid_fail += 1;
                    counts
                        .failures
                        .push(format!("{name} tcId {} invalid, accepted", v.tc_id));
                }
                (other, _) => panic!("{name} tcId {}: unknown result {other}", v.tc_id),
            }
        }
    }
    assert_eq!(seen, file.number_of_tests, "{name}: numberOfTests");
    counts
}

native_and_wasm!(wycheproof_vectors);

fn wycheproof_vectors(build: Build) {
    let files = [
        (
            "mldsa_44_verify_test.json",
            include_str!("../../../../vectors/mldsa_44_verify_test.json"),
            "ML-DSA-44",
        ),
        (
            "mldsa_65_verify_test.json",
            include_str!("../../../../vectors/mldsa_65_verify_test.json"),
            "ML-DSA-65",
        ),
        (
            "mldsa_87_verify_test.json",
            include_str!("../../../../vectors/mldsa_87_verify_test.json"),
            "ML-DSA-87",
        ),
    ];
    let mut failures = Vec::new();
    let mut messages = Vec::new();
    println!();
    println!("harness, and `verify` on the {build:?} contract");
    println!(
        "| file | valid pass | valid fail | invalid pass | invalid fail | to host | rejected by length |"
    );
    println!("| --- | --- | --- | --- | --- | --- | --- |");
    for (name, json, algorithm) in files {
        let c = run(name, json, algorithm, build);
        println!(
            "| {name} | {} | {} | {} | {} | {} | {} |",
            c.valid_pass,
            c.valid_fail,
            c.invalid_pass,
            c.invalid_fail,
            c.to_host,
            c.rejected_by_length
        );
        failures.extend(c.failures);
        messages.push((name, c.host_messages, c.verify_outcomes));
    }
    println!();
    for (name, harness, verify) in messages {
        println!("{name} harness rejections: {harness:?}");
        println!("{name} verify outcomes: {verify:?}");
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
