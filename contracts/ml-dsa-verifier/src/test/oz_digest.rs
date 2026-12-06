//! The signature payload and the preimage-v1 auth digest from
//! `smart-account-kit`, which `@stellar-pq-kit/oz` signs, written by
//! `tools/gen-oz-digest-fixtures.mjs` to `fixtures/oz-digest-fixtures.json`.
//! The signature payload is recomputed here from the entry as the Soroban host
//! does, and the digest from OpenZeppelin's definition.

use serde::Deserialize;
use soroban_sdk::{
    contracttype,
    xdr::{
        Hash, HashIdPreimage, HashIdPreimageSorobanAuthorization,
        HashIdPreimageSorobanAuthorizationWithAddress, Limits, ReadXdr, ScAddress,
        SorobanAuthorizationEntry, SorobanCredentials, ToXdr, WriteXdr,
    },
    Address, Bytes, BytesN, Env,
};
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
    network_passphrase: String,
    auth_digest_scheme: String,
    cases: Vec<Case>,
}

#[derive(Deserialize)]
struct Case {
    credentials: String,
    account: String,
    context_rule_ids: Vec<u32>,
    expiration: u32,
    entry: String,
    signature_payload: String,
    auth_digest: String,
}

fn sha256(e: &Env, data: &[u8]) -> BytesN<32> {
    e.crypto().sha256(&Bytes::from_slice(e, data)).to_bytes()
}

/// The signature payload of `entry` once it is signed with `expiration`, built
/// as `AccountAuthorizationTracker::get_signature_payload` builds it in
/// soroban-env-host 30.0.1, src/auth.rs:2702-2733: V1 (`Address`) credentials
/// hash a `SorobanAuthorization` preimage, and V2 (`AddressV2`) credentials a
/// `SorobanAuthorizationWithAddress` preimage, which adds the address
/// (`uses_preimage_with_address`, src/auth.rs:595-596). The nonce and
/// expiration come from the credentials (src/auth.rs:2431-2448) and the hash is
/// sha256 of the XDR (`metered_hash_xdr`, src/host/metered_hash.rs:70-81).
/// Returns the credentials name as the fixture writes it, the address and the
/// payload.
fn signature_payload(
    e: &Env,
    network_id: &BytesN<32>,
    entry: &SorobanAuthorizationEntry,
    expiration: u32,
) -> (&'static str, ScAddress, BytesN<32>) {
    let network_id = Hash(network_id.to_array());
    let invocation = entry.root_invocation.clone();
    let (name, address, preimage) = match &entry.credentials {
        SorobanCredentials::Address(c) => (
            "address",
            c.address.clone(),
            HashIdPreimage::SorobanAuthorization(HashIdPreimageSorobanAuthorization {
                network_id,
                nonce: c.nonce,
                signature_expiration_ledger: expiration,
                invocation,
            }),
        ),
        SorobanCredentials::AddressV2(c) => (
            "address_v2",
            c.address.clone(),
            HashIdPreimage::SorobanAuthorizationWithAddress(
                HashIdPreimageSorobanAuthorizationWithAddress {
                    network_id,
                    address: c.address.clone(),
                    nonce: c.nonce,
                    signature_expiration_ledger: expiration,
                    invocation,
                },
            ),
        ),
        other => panic!("unexpected credentials {other:?}"),
    };
    let xdr = WriteXdr::to_xdr(&preimage, Limits::none()).expect("preimage XDR");
    (name, address, sha256(e, &xdr))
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
    assert_eq!(file.cases.len(), 7);
    let count = |name: &str| file.cases.iter().filter(|c| c.credentials == name).count();
    assert_eq!((count("address"), count("address_v2")), (5, 2));
    for (i, c) in file.cases.iter().enumerate() {
        let e = env();
        let network_id = sha256(&e, file.network_passphrase.as_bytes());
        let entry = SorobanAuthorizationEntry::from_xdr_base64(&c.entry, Limits::none())
            .expect("fixture entry is not a SorobanAuthorizationEntry");
        let (credentials, address, payload) =
            signature_payload(&e, &network_id, &entry, c.expiration);
        assert_eq!(credentials, c.credentials, "case {i}");
        assert_eq!(
            address,
            ScAddress::from(Address::from_str(&e, &c.account)),
            "case {i}"
        );
        assert_eq!(payload, bytes32(&e, &c.signature_payload), "case {i}");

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
