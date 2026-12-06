//! Each test runs against the native contract and, ignored by default,
//! against the release wasm. See [`super::native_and_wasm`].

use soroban_sdk::{Bytes, Error, Vec};

use super::{
    bytes, commitment, env, native_and_wasm, sign, signed, Build, Variant, HASH, VARIANTS,
};
use crate::{MlDsaVerifierError, CONTEXT};

native_and_wasm!(
    canonicalize_key_returns_32_byte_key_data,
    canonicalize_key_0_bytes_fails,
    canonicalize_key_31_bytes_fails,
    canonicalize_key_33_bytes_fails,
    batch_canonicalize_key_preserves_order,
    batch_canonicalize_key_keeps_duplicates_in_order,
    batch_canonicalize_key_of_empty_batch_returns_empty,
    batch_canonicalize_key_fails_when_one_key_has_wrong_length,
    canonicalize_key_keeps_distinct_commitments_distinct,
);

fn key_data_invalid() -> Error {
    Error::from_contract_error(MlDsaVerifierError::KeyDataInvalid as u32)
}

fn canonicalize_key_returns_32_byte_key_data(build: Build) {
    let e = env();
    let key_data = commitment(&e, &signed(Variant::MlDsa65).public_key);
    assert_eq!(build.client(&e).canonicalize_key(&key_data), key_data);
}

fn canonicalize_key_0_bytes_fails(build: Build) {
    let e = env();
    let result = build.client(&e).try_canonicalize_key(&bytes(&e, &[]));
    assert_eq!(result, Err(Ok(key_data_invalid())));
}

fn canonicalize_key_31_bytes_fails(build: Build) {
    let e = env();
    let result = build.client(&e).try_canonicalize_key(&bytes(&e, &[1; 31]));
    assert_eq!(result, Err(Ok(key_data_invalid())));
}

fn canonicalize_key_33_bytes_fails(build: Build) {
    let e = env();
    let result = build.client(&e).try_canonicalize_key(&bytes(&e, &[1; 33]));
    assert_eq!(result, Err(Ok(key_data_invalid())));
}

fn batch_canonicalize_key_preserves_order(build: Build) {
    let e = env();
    let keys = VARIANTS.map(|variant| commitment(&e, &signed(variant).public_key));
    let canonical = build
        .client(&e)
        .batch_canonicalize_key(&Vec::from_array(&e, keys.clone()));

    assert_eq!(canonical.len(), 3);
    assert_eq!(canonical.get(0).unwrap(), keys[0]);
    assert_eq!(canonical.get(1).unwrap(), keys[1]);
    assert_eq!(canonical.get(2).unwrap(), keys[2]);
}

fn batch_canonicalize_key_keeps_duplicates_in_order(build: Build) {
    let e = env();
    let a = commitment(&e, &signed(Variant::MlDsa44).public_key);
    let b = commitment(&e, &signed(Variant::MlDsa87).public_key);
    let keys = Vec::from_array(&e, [b.clone(), a.clone(), a, b]);
    let canonical = build.client(&e).batch_canonicalize_key(&keys);
    assert_eq!(canonical, keys);
}

fn batch_canonicalize_key_of_empty_batch_returns_empty(build: Build) {
    let e = env();
    let canonical = build.client(&e).batch_canonicalize_key(&Vec::new(&e));
    assert_eq!(canonical, Vec::<Bytes>::new(&e));
}

fn batch_canonicalize_key_fails_when_one_key_has_wrong_length(build: Build) {
    let e = env();
    let valid = commitment(&e, &signed(Variant::MlDsa44).public_key);
    let keys = Vec::from_array(&e, [valid, bytes(&e, &[1; 33])]);
    let result = build.client(&e).try_batch_canonicalize_key(&keys);
    assert_eq!(result, Err(Ok(key_data_invalid())));
}

fn canonicalize_key_keeps_distinct_commitments_distinct(build: Build) {
    for variant in VARIANTS {
        let e = env();
        let client = build.client(&e);
        let public_key = signed(variant).public_key;
        let other = sign(variant, 2, &HASH, CONTEXT).public_key;

        let canonical = client.canonicalize_key(&commitment(&e, &public_key));
        let again = client.canonicalize_key(&commitment(&e, &public_key));
        let different = client.canonicalize_key(&commitment(&e, &other));

        assert_eq!(canonical, again, "{variant:?}");
        assert_ne!(canonical, different, "{variant:?}");
    }
}
