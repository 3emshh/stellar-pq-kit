//! Each test runs against the native contract and, ignored by default,
//! against the release wasm. See [`super::native_and_wasm`].

use soroban_sdk::{
    contracttype,
    xdr::{
        Limits, ScBytes, ScError, ScErrorCode, ScMap, ScMapEntry, ScSymbol, ScVal, ToXdr, WriteXdr,
    },
    Bytes, Env, Error, InvokeError,
};
use std::{fmt::Debug, vec, vec::Vec};

use super::{
    bytes, caught_panic, commitment, env, first_error, host_rejection, native_and_wasm, sig_data,
    sign, signed, Build, Variant, HASH, VARIANTS,
};
use crate::{MlDsaVerifierError, CONTEXT};

native_and_wasm!(
    valid_signature_verifies_for_each_variant,
    wrong_key_data_returns_false,
    public_key_of_no_variant_returns_false,
    signature_of_wrong_length_returns_false,
    signature_of_another_variant_returns_false,
    signature_under_another_context_fails_in_host,
    altered_hash_fails_in_host,
    altered_signature_fails_in_host,
    malformed_signature_fails_in_host,
    signature_by_another_committed_key_fails_in_host,
    sig_data_that_is_not_xdr_fails_in_host,
    sig_data_with_extra_field_verifies,
    sig_data_with_non_symbol_key_fails,
    sig_data_with_unsorted_or_repeated_keys_fails_in_host,
    sig_data_of_another_type_panics,
    key_data_of_wrong_length_panics,
    hash_of_wrong_length_returns_contract_error,
);

fn valid_signature_verifies_for_each_variant(build: Build) {
    for variant in VARIANTS {
        let e = env();
        let s = signed(variant);
        let ok = build.client(&e).verify(
            &bytes(&e, &HASH),
            &commitment(&e, &s.public_key),
            &sig_data(&e, &s.public_key, &s.signature),
        );
        assert!(ok, "{variant:?}");
    }
}

fn wrong_key_data_returns_false(build: Build) {
    for variant in VARIANTS {
        let e = env();
        let s = signed(variant);
        let other = sign(variant, 2, &HASH, CONTEXT);
        let result = build.client(&e).try_verify(
            &bytes(&e, &HASH),
            &commitment(&e, &other.public_key),
            &sig_data(&e, &s.public_key, &s.signature),
        );
        assert_eq!(result, Ok(Ok(false)), "{variant:?}");
    }
}

fn public_key_of_no_variant_returns_false(build: Build) {
    let e = env();
    let s = signed(Variant::MlDsa65);
    let mut longer = s.public_key.clone();
    longer.push(0);
    let shorter = &s.public_key[..s.public_key.len() - 1];
    for public_key in [&longer[..], shorter, &[][..]] {
        let result = build.client(&e).try_verify(
            &bytes(&e, &HASH),
            &commitment(&e, public_key),
            &sig_data(&e, public_key, &s.signature),
        );
        assert_eq!(
            result,
            Ok(Ok(false)),
            "public key of {} bytes",
            public_key.len()
        );
    }
}

fn signature_of_wrong_length_returns_false(build: Build) {
    for variant in VARIANTS {
        let e = env();
        let s = signed(variant);
        let mut longer = s.signature.clone();
        longer.push(0);
        let shorter = &s.signature[..s.signature.len() - 1];
        for signature in [&longer[..], shorter] {
            let result = build.client(&e).try_verify(
                &bytes(&e, &HASH),
                &commitment(&e, &s.public_key),
                &sig_data(&e, &s.public_key, signature),
            );
            assert_eq!(
                result,
                Ok(Ok(false)),
                "{variant:?}, {} bytes",
                signature.len()
            );
        }
    }
}

fn signature_of_another_variant_returns_false(build: Build) {
    for key_variant in VARIANTS {
        for sig_variant in VARIANTS {
            if key_variant == sig_variant {
                continue;
            }
            let e = env();
            let key = signed(key_variant);
            let sig = signed(sig_variant);
            let result = build.client(&e).try_verify(
                &bytes(&e, &HASH),
                &commitment(&e, &key.public_key),
                &sig_data(&e, &key.public_key, &sig.signature),
            );
            assert_eq!(
                result,
                Ok(Ok(false)),
                "{key_variant:?} key, {sig_variant:?} signature"
            );
        }
    }
}

fn signature_under_another_context_fails_in_host(build: Build) {
    for variant in VARIANTS {
        for ctx in [&b""[..], b"nido-mldsa-v2"] {
            let e = env();
            let s = sign(variant, 1, &HASH, ctx);
            let result = build.client(&e).try_verify(
                &bytes(&e, &HASH),
                &commitment(&e, &s.public_key),
                &sig_data(&e, &s.public_key, &s.signature),
            );
            assert_eq!(
                host_rejection(&e, result),
                "failed verification",
                "{variant:?}, context {ctx:?}"
            );
        }
    }
}

fn altered_hash_fails_in_host(build: Build) {
    for variant in VARIANTS {
        let e = env();
        let s = signed(variant);
        let mut hash = HASH;
        hash[31] ^= 1;
        let result = build.client(&e).try_verify(
            &bytes(&e, &hash),
            &commitment(&e, &s.public_key),
            &sig_data(&e, &s.public_key, &s.signature),
        );
        assert_eq!(
            host_rejection(&e, result),
            "failed verification",
            "{variant:?}"
        );
    }
}

fn altered_signature_fails_in_host(build: Build) {
    for variant in VARIANTS {
        for index in [0, 100] {
            let e = env();
            let s = signed(variant);
            let mut signature = s.signature.clone();
            signature[index] ^= 1;
            let result = build.client(&e).try_verify(
                &bytes(&e, &HASH),
                &commitment(&e, &s.public_key),
                &sig_data(&e, &s.public_key, &signature),
            );
            assert_eq!(
                host_rejection(&e, result),
                "failed verification",
                "{variant:?}, byte {index}"
            );
        }
    }
}

/// Byte layout of an encoded signature: `c_tilde || z || h` (FIPS 204
/// Algorithm 26), with `l` polynomials of 256 coefficients in `z`. Values
/// from FIPS 204 Table 1; [`malformed_signature_fails_in_host`] checks that
/// they add up to the signature length.
struct Layout {
    c_tilde_len: usize,
    l: usize,
    z_coefficient_bits: usize,
    gamma1: u32,
    beta: u32,
    omega: usize,
    k: usize,
}

fn layout(variant: Variant) -> Layout {
    match variant {
        Variant::MlDsa44 => Layout {
            c_tilde_len: 32,
            l: 4,
            z_coefficient_bits: 18,
            gamma1: 1 << 17,
            beta: 78,
            omega: 80,
            k: 4,
        },
        Variant::MlDsa65 => Layout {
            c_tilde_len: 48,
            l: 5,
            z_coefficient_bits: 20,
            gamma1: 1 << 19,
            beta: 196,
            omega: 55,
            k: 6,
        },
        Variant::MlDsa87 => Layout {
            c_tilde_len: 64,
            l: 7,
            z_coefficient_bits: 20,
            gamma1: 1 << 19,
            beta: 120,
            omega: 75,
            k: 8,
        },
    }
}

/// Sets the first coefficient of `z` to `value`. `z` is packed as
/// `gamma1 - z`, little-endian (FIPS 204 Algorithm 17).
fn set_first_z(signature: &mut [u8], l: &Layout, value: u32) {
    let packed = l.gamma1 - value;
    for bit in 0..l.z_coefficient_bits {
        let byte = &mut signature[l.c_tilde_len + bit / 8];
        let mask = 1 << (bit % 8);
        if packed >> bit & 1 == 1 {
            *byte |= mask;
        } else {
            *byte &= !mask;
        }
    }
}

/// Signatures the host rejects while decoding, made by changing one field of
/// a valid signature under [`CONTEXT`]: two hint encodings that
/// `HintBitUnpack` (FIPS 204 Algorithm 21) rejects, and a `z` coefficient at
/// `gamma1 - beta`, which fails the norm check of `ML-DSA.Verify_internal`
/// (Algorithm 8, step 13). The RustCrypto `ml-dsa` crate behind the host runs
/// that norm check while decoding, so all three are "malformed signature".
fn malformed_signature_fails_in_host(build: Build) {
    for variant in VARIANTS {
        let s = signed(variant);
        let l = layout(variant);
        let z_len = l.l * 256 * l.z_coefficient_bits / 8;
        assert_eq!(
            l.c_tilde_len + z_len + l.omega + l.k,
            s.signature.len(),
            "{variant:?} layout"
        );
        let hint = s.signature.len() - l.omega - l.k;

        let mut count_above_omega = s.signature.clone();
        *count_above_omega.last_mut().unwrap() = (l.omega + 1) as u8;

        let mut repeated_index = s.signature.clone();
        let cuts = &s.signature[hint + l.omega..];
        let start = (0..l.k)
            .map(|i| if i == 0 { 0 } else { usize::from(cuts[i - 1]) })
            .zip(cuts.iter().map(|&c| usize::from(c)))
            .find(|(start, end)| end - start >= 2)
            .map(|(start, _)| start)
            .expect("a polynomial with two hints");
        repeated_index[hint + start + 1] = repeated_index[hint + start];

        let mut z_at_bound = s.signature.clone();
        set_first_z(&mut z_at_bound, &l, l.gamma1 - l.beta);

        for (name, signature) in [
            ("hint count above omega", count_above_omega),
            ("repeated hint index", repeated_index),
            ("z at gamma1 - beta", z_at_bound),
        ] {
            let e = env();
            let result = build.client(&e).try_verify(
                &bytes(&e, &HASH),
                &commitment(&e, &s.public_key),
                &sig_data(&e, &s.public_key, &signature),
            );
            assert_eq!(
                host_rejection(&e, result),
                "malformed signature",
                "{variant:?}, {name}"
            );
        }

        // One below the bound decodes, so the check above hit the bound.
        let mut z_below_bound = s.signature.clone();
        set_first_z(&mut z_below_bound, &l, l.gamma1 - l.beta - 1);
        let e = env();
        let result = build.client(&e).try_verify(
            &bytes(&e, &HASH),
            &commitment(&e, &s.public_key),
            &sig_data(&e, &s.public_key, &z_below_bound),
        );
        assert_eq!(
            host_rejection(&e, result),
            "failed verification",
            "{variant:?}, z at gamma1 - beta - 1"
        );
    }
}

fn signature_by_another_committed_key_fails_in_host(build: Build) {
    for variant in VARIANTS {
        let e = env();
        let s = signed(variant);
        let other = sign(variant, 2, &HASH, CONTEXT);
        let result = build.client(&e).try_verify(
            &bytes(&e, &HASH),
            &commitment(&e, &other.public_key),
            &sig_data(&e, &other.public_key, &s.signature),
        );
        assert_eq!(
            host_rejection(&e, result),
            "failed verification",
            "{variant:?}"
        );
    }
}

fn sig_data_that_is_not_xdr_fails_in_host(build: Build) {
    let s = signed(Variant::MlDsa44);
    let valid: Vec<u8> = {
        let e = env();
        sig_data(&e, &s.public_key, &s.signature).iter().collect()
    };
    let mut trailing = valid.clone();
    trailing.push(0);
    // The host's XDR reader reports input that ends early as a length limit
    // and any other malformed input as an invalid value.
    let ended_early = (
        ScError::Context(ScErrorCode::ExceededLimit),
        "LengthLimitExceeded",
    );
    let malformed = (ScError::Value(ScErrorCode::InvalidInput), "Invalid");
    let cases: [(&str, &[u8], _); 4] = [
        ("empty", &[], ended_early.clone()),
        ("0xff bytes", &[0xff; 8], malformed.clone()),
        ("truncated", &valid[..valid.len() - 1], ended_early),
        ("trailing byte", &trailing, malformed),
    ];
    for (name, input, (expected_error, expected_message)) in cases {
        let e = env();
        let result = build.client(&e).try_verify(
            &bytes(&e, &HASH),
            &commitment(&e, &s.public_key),
            &bytes(&e, input),
        );
        let (error, message) = first_error(&e, result);
        assert_eq!(error, expected_error, "{name}");
        assert_eq!(message, expected_message, "{name}");
    }
}

/// The XDR of an `ScVal::Map` with `entries` in the given order, which the
/// SDK would not produce. `verify` reads it as [`crate::SigData`].
fn map_xdr(e: &Env, entries: Vec<(ScVal, ScVal)>) -> Bytes {
    let entries: Vec<ScMapEntry> = entries
        .into_iter()
        .map(|(key, val)| ScMapEntry { key, val })
        .collect();
    let map = ScVal::Map(Some(ScMap(entries.try_into().unwrap())));
    let xdr = WriteXdr::to_xdr(&map, Limits::none()).unwrap();
    bytes(e, &xdr)
}

fn symbol(name: &str) -> ScVal {
    ScVal::Symbol(ScSymbol(name.try_into().unwrap()))
}

fn sc_bytes(data: &[u8]) -> ScVal {
    ScVal::Bytes(ScBytes(data.to_vec().try_into().unwrap()))
}

/// The two fields of [`crate::SigData`] as map entries, in key order.
fn sig_data_entries(public_key: &[u8], signature: &[u8]) -> Vec<(ScVal, ScVal)> {
    vec![
        (symbol("public_key"), sc_bytes(public_key)),
        (symbol("signature"), sc_bytes(signature)),
    ]
}

fn sig_data_with_extra_field_verifies(build: Build) {
    for variant in VARIANTS {
        let e = env();
        let s = signed(variant);
        let mut entries = sig_data_entries(&s.public_key, &s.signature);
        // "extra" sorts before "public_key", so the map stays in key order.
        entries.insert(0, (symbol("extra"), ScVal::U32(42)));
        let with_extra = map_xdr(&e, entries);
        let encoded = sig_data(&e, &s.public_key, &s.signature);
        assert_eq!(
            map_xdr(&e, sig_data_entries(&s.public_key, &s.signature)),
            encoded,
            "{variant:?}: the map without the extra field is the SDK encoding"
        );
        assert_ne!(with_extra, encoded, "{variant:?}");
        let result = build.client(&e).try_verify(
            &bytes(&e, &HASH),
            &commitment(&e, &s.public_key),
            &with_extra,
        );
        assert_eq!(result, Ok(Ok(true)), "{variant:?}");
    }
}

/// The host only takes `Symbol` map keys when it unpacks a struct. The wasm
/// traps in that host call. Natively the SDK unwraps the host error, which
/// is a Rust panic in the contract.
fn sig_data_with_non_symbol_key_fails(build: Build) {
    let s = signed(Variant::MlDsa44);
    let mut before = sig_data_entries(&s.public_key, &s.signature);
    before.insert(0, (ScVal::U32(1), sc_bytes(&s.public_key)));
    let mut after = sig_data_entries(&s.public_key, &s.signature);
    after.push((
        ScVal::Vec(Some(vec![ScVal::U32(1)].try_into().unwrap())),
        ScVal::U32(9),
    ));
    for (name, entries) in [("U32 key first", before), ("Vec key last", after)] {
        let e = env();
        let input = map_xdr(&e, entries);
        let result =
            build
                .client(&e)
                .try_verify(&bytes(&e, &HASH), &commitment(&e, &s.public_key), &input);
        let (error, message) = first_error(&e, result);
        let panic = caught_panic(&e);
        match build {
            Build::Native => {
                assert_eq!(error, ScError::WasmVm(ScErrorCode::InvalidAction), "{name}");
                let expected = "called `Result::unwrap()` on an `Err` value: \
                    HostError: Error(Value, UnexpectedType)";
                assert!(
                    panic.as_deref().is_some_and(|m| m.starts_with(expected)),
                    "{name}: {panic:?}"
                );
            }
            Build::Wasm => {
                assert_eq!(error, ScError::Value(ScErrorCode::UnexpectedType), "{name}");
                assert_eq!(
                    message,
                    "escalating error to VM trap from failed host function call: \
                     sparse_map_unpack_to_linear_memory",
                    "{name}"
                );
                assert_eq!(panic, None, "{name}");
            }
        }
    }
}

fn sig_data_with_unsorted_or_repeated_keys_fails_in_host(build: Build) {
    let s = signed(Variant::MlDsa44);
    let mut unsorted = sig_data_entries(&s.public_key, &s.signature);
    unsorted.reverse();
    let mut repeated = sig_data_entries(&s.public_key, &s.signature);
    repeated.insert(0, repeated[0].clone());
    for (name, entries) in [("keys out of order", unsorted), ("repeated key", repeated)] {
        let e = env();
        let input = map_xdr(&e, entries);
        let result =
            build
                .client(&e)
                .try_verify(&bytes(&e, &HASH), &commitment(&e, &s.public_key), &input);
        let (error, message) = first_error(&e, result);
        assert_eq!(error, ScError::Object(ScErrorCode::InvalidInput), "{name}");
        assert_eq!(
            message, "ScMap was not sorted by key for conversion to host object",
            "{name}"
        );
        assert_eq!(caught_panic(&e), None, "{name}");
    }
}

/// Asserts that `result` is a Rust panic in the contract. Natively the test
/// host logs the panic message, which must start with `native_message`. The
/// wasm build has no message: its panic handler traps as unreachable.
fn assert_contract_panic<T: Debug, C: Debug>(
    e: &Env,
    build: Build,
    result: Result<Result<T, C>, Result<Error, InvokeError>>,
    native_message: &str,
    name: &str,
) {
    let (error, message) = first_error(e, result);
    assert_eq!(error, ScError::WasmVm(ScErrorCode::InvalidAction), "{name}");
    let panic = caught_panic(e);
    match build {
        Build::Native => assert!(
            panic
                .as_deref()
                .is_some_and(|m| m.starts_with(native_message)),
            "{name}: {panic:?}"
        ),
        // Every Rust panic in the wasm traps the same way, so this branch
        // shows that the contract panicked, not which panic it was.
        Build::Wasm => {
            assert_eq!(panic, None, "{name}");
            assert_eq!(message, "VM call trapped: UnreachableCodeReached", "{name}");
        }
    }
}

fn sig_data_of_another_type_panics(build: Build) {
    #[contracttype]
    struct NoSignature {
        public_key: Bytes,
    }
    let s = signed(Variant::MlDsa44);
    for name in ["Bytes", "struct without signature"] {
        let e = env();
        let input = match name {
            "Bytes" => bytes(&e, &s.signature).to_xdr(&e),
            _ => NoSignature {
                public_key: bytes(&e, &s.public_key),
            }
            .to_xdr(&e),
        };
        let result =
            build
                .client(&e)
                .try_verify(&bytes(&e, &HASH), &commitment(&e, &s.public_key), &input);
        assert_contract_panic(&e, build, result, "SigData with correct format", name);
    }
}

fn key_data_of_wrong_length_panics(build: Build) {
    let s = signed(Variant::MlDsa65);
    for len in [0, 31, 33] {
        let e = env();
        let key_data = bytes(&e, &vec![1; len]);
        let result = build.client(&e).try_verify(
            &bytes(&e, &HASH),
            &key_data,
            &sig_data(&e, &s.public_key, &s.signature),
        );
        let name = std::format!("{len} bytes");
        assert_contract_panic(&e, build, result, "32-byte key_data", &name);
    }
}

fn hash_of_wrong_length_returns_contract_error(build: Build) {
    let s = signed(Variant::MlDsa87);
    let expected = Error::from_contract_error(MlDsaVerifierError::HashLengthInvalid as u32);
    for len in [0, 31, 33, 64] {
        let e = env();
        let result = build.client(&e).try_verify(
            &bytes(&e, &vec![7; len]),
            &commitment(&e, &s.public_key),
            &sig_data(&e, &s.public_key, &s.signature),
        );
        assert_eq!(result, Err(Ok(expected)), "{len} bytes");
    }
}
