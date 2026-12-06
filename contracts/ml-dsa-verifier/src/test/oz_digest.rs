//! The preimage-v1 auth digest from `smart-account-kit`, which
//! `@stellar-pq-kit/oz` signs, written by `tools/gen-oz-digest-fixtures.mjs` to
//! `fixtures/oz-digest-fixtures.json`, recomputed here from OpenZeppelin's
//! definition.

use serde::Deserialize;
use soroban_sdk::{contracttype, xdr::ToXdr, Address, BytesN, Env};
use std::{string::String, vec::Vec};

use super::env;

const FIXTURES: &str = include_str!("../../../../fixtures/oz-digest-fixtures.json");

// Copied from OpenZeppelin stellar-contracts v0.9.0-rc.1 (commit 1f88887),
// packages/accounts/src/smart_account/storage.rs:157. `oz_digest` below is
// `AuthDigestPreimage::digest` from the same file, lines 172-173.
#[contracttype]
#[derive(Clone, Debug, PartialEq)]
pub struct AuthDigestPreimage {
    pub account: Address,
    pub signature_payload: BytesN<32>,
    pub context_rule_ids: soroban_sdk::Vec<u32>,
}

fn oz_digest(e: &Env, preimage: &AuthDigestPreimage) -> BytesN<32> {
    e.crypto().sha256(&preimage.clone().to_xdr(e)).to_bytes()
}

#[derive(Deserialize)]
struct File {
    script: String,
    auth_digest_scheme: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    account: String,
    context_rule_ids: Vec<u32>,
    signature_payload: String,
    auth_digest: String,
}

fn bytes32(e: &Env, s: &str) -> BytesN<32> {
    let bytes: [u8; 32] = hex::decode(s)
        .expect("fixture is not hex")
        .try_into()
        .expect("fixture is not 32 bytes");
    BytesN::from_array(e, &bytes)
}

#[test]
fn smart_account_kit_preimage_v1_digest_matches_openzeppelin() {
    let file: File = serde_json::from_str(FIXTURES).expect("fixture file is not valid JSON");
    assert_eq!(file.script, "tools/gen-oz-digest-fixtures.mjs");
    assert_eq!(file.auth_digest_scheme, "preimage-v1");
    assert_eq!(file.cases.len(), 5);
    for (i, c) in file.cases.iter().enumerate() {
        let e = env();
        let preimage = AuthDigestPreimage {
            account: Address::from_str(&e, &c.account),
            signature_payload: bytes32(&e, &c.signature_payload),
            context_rule_ids: soroban_sdk::Vec::from_slice(&e, &c.context_rule_ids),
        };
        assert_eq!(
            oz_digest(&e, &preimage),
            bytes32(&e, &c.auth_digest),
            "case {i}"
        );
    }
}
