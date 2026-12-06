//! CPU instructions and memory of one successful `verify` call per variant,
//! from the test budget. The budget is reset before every top-level
//! invocation, so after the call it holds that call alone.
//!
//! `verify_cost_native` runs the contract as native Rust, which the SDK notes
//! underestimates VM costs. `verify_cost_wasm` loads the release build and is
//! ignored by default: run `stellar contract build --locked` first, then
//! `cargo test -- --ignored --nocapture verify_cost_wasm`.

use soroban_sdk::{
    testutils::budget::{Budget, ContractCostType},
    Address, Env,
};
use std::println;

use super::{bytes, commitment, env, release_wasm, sig_data, signed, Variant, HASH, VARIANTS};
use crate::{MlDsaVerifier, MlDsaVerifierClient};

fn cost_types(variant: Variant) -> [ContractCostType; 3] {
    match variant {
        Variant::MlDsa44 => [
            ContractCostType::MlDsa44DecodeVerifyingKey,
            ContractCostType::MlDsa44DecodeSignature,
            ContractCostType::VerifyMlDsa44Sig,
        ],
        Variant::MlDsa65 => [
            ContractCostType::MlDsa65DecodeVerifyingKey,
            ContractCostType::MlDsa65DecodeSignature,
            ContractCostType::VerifyMlDsa65Sig,
        ],
        Variant::MlDsa87 => [
            ContractCostType::MlDsa87DecodeVerifyingKey,
            ContractCostType::MlDsa87DecodeSignature,
            ContractCostType::VerifyMlDsa87Sig,
        ],
    }
}

/// Calls `verify` once with a valid signature and returns the budget.
fn measure(e: &Env, contract: &Address, variant: Variant) -> Budget {
    let s = signed(variant);
    let hash = bytes(e, &HASH);
    let key_data = commitment(e, &s.public_key);
    let sig_data = sig_data(e, &s.public_key, &s.signature);
    let ok = MlDsaVerifierClient::new(e, contract).verify(&hash, &key_data, &sig_data);
    assert!(ok, "{variant:?}");
    e.cost_estimate().budget()
}

fn print_table(label: &str, register: impl Fn(&Env) -> Address) {
    println!();
    println!("{label}");
    println!(
        "| variant | cpu total | mem total | decode key cpu | decode sig cpu | verify cpu | verify mem |"
    );
    println!("| --- | --- | --- | --- | --- | --- | --- |");
    for variant in VARIANTS {
        let e = env();
        let contract = register(&e);
        let budget = measure(&e, &contract, variant);
        let [key, sig, verify] = cost_types(variant).map(|t| budget.tracker(t));
        assert_eq!(
            (key.iterations, sig.iterations, verify.iterations),
            (1, 1, 1)
        );
        println!(
            "| {variant:?} | {} | {} | {} | {} | {} | {} |",
            budget.cpu_instruction_cost(),
            budget.memory_bytes_cost(),
            key.cpu,
            sig.cpu,
            verify.cpu,
            verify.mem,
        );
    }
}

#[test]
fn verify_cost_native() {
    print_table("native contract", |e| e.register(MlDsaVerifier, ()));
}

#[test]
#[ignore = "needs the release wasm from `stellar contract build`"]
fn verify_cost_wasm() {
    let wasm = release_wasm();
    println!();
    println!("release wasm ({} bytes)", wasm.len());
    print_table("wasm contract", |e| e.register(wasm, ()));
}
