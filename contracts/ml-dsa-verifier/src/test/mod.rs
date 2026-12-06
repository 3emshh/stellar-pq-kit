mod budget;
mod canonicalize;
mod kit;
mod noble;
mod oz_digest;
mod verify;
mod wycheproof;

use core::fmt::Debug;
use ml_dsa::{MlDsa44, MlDsa65, MlDsa87, MlDsaParams, SigningKey, B32};
use soroban_sdk::{
    testutils::EnvTestConfig,
    xdr::ToXdr,
    xdr::{ContractEventBody, ScError, ScErrorCode, ScErrorType, ScVal},
    Bytes, Env, Error, InvokeError,
};
use std::{
    fs, panic,
    path::{Path, PathBuf},
    string::String,
    sync::OnceLock,
    time::SystemTime,
    vec::Vec,
};

use crate::{MlDsaVerifier, MlDsaVerifierClient, SigData, CONTEXT};

/// Which build of the contract a test registers.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Build {
    /// The crate compiled into the test binary. Rust panics are caught and
    /// logged with their message.
    Native,
    /// The release wasm from `stellar contract build`, run in the VM as a
    /// deployed contract runs.
    Wasm,
}

impl Build {
    pub(crate) fn client(self, e: &Env) -> MlDsaVerifierClient<'_> {
        let id = match self {
            Build::Native => e.register(MlDsaVerifier, ()),
            Build::Wasm => e.register(release_wasm(), ()),
        };
        MlDsaVerifierClient::new(e, &id)
    }
}

fn modified(path: &Path) -> SystemTime {
    fs::metadata(path)
        .and_then(|m| m.modified())
        .unwrap_or_else(|err| panic!("{}: {err}", path.display()))
}

/// Pushes every file under `dir`, recursively.
fn files_under(dir: &Path, files: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|err| panic!("{}: {err}", dir.display()));
    for entry in entries {
        let path = entry.expect("directory entry").path();
        if path.is_dir() {
            files_under(&path, files);
        } else {
            files.push(path);
        }
    }
}

/// The files the guard in [`release_wasm`] compares the wasm against: every
/// file under `src/`, every `Cargo.toml` of the workspace (members are
/// `contracts/*`) and `Cargo.lock`.
fn wasm_inputs(crate_dir: &Path, workspace: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    files_under(&crate_dir.join("src"), &mut files);
    files.push(workspace.join("Cargo.toml"));
    files.push(workspace.join("Cargo.lock"));
    let members = workspace.join("contracts");
    let entries =
        fs::read_dir(&members).unwrap_or_else(|err| panic!("{}: {err}", members.display()));
    for entry in entries {
        let manifest = entry.expect("directory entry").path().join("Cargo.toml");
        if manifest.is_file() {
            files.push(manifest);
        }
    }
    files
}

/// The release wasm, read once. Panics when it is missing or older than any
/// file from [`wasm_inputs`]. This is a safety net based on file times;
/// `tools/test-wasm.ps1` builds the wasm before it runs the wasm tests.
pub(crate) fn release_wasm() -> &'static [u8] {
    static WASM: OnceLock<Vec<u8>> = OnceLock::new();
    WASM.get_or_init(|| {
        let crate_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let workspace = crate_dir.ancestors().nth(2).expect("workspace root");
        let path = workspace.join("target/wasm32v1-none/release/ml_dsa_verifier.wasm");
        if !path.is_file() {
            panic!("{} is missing; run tools/test-wasm.ps1", path.display());
        }
        let built = modified(&path);
        for input in wasm_inputs(&crate_dir, workspace) {
            assert!(
                built >= modified(&input),
                "{} is older than {}; run tools/test-wasm.ps1",
                path.display(),
                input.display()
            );
        }
        fs::read(&path).unwrap_or_else(|err| panic!("{}: {err}", path.display()))
    })
}

/// For each test body `fn name(build: Build)`, defines `native::name`, which
/// runs by default, and `wasm::name`, which is ignored because it needs the
/// release wasm. `tools/test-wasm.ps1` builds the wasm and runs both.
macro_rules! native_and_wasm {
    ($($name:ident),+ $(,)?) => {
        mod native {
            $(
                #[test]
                fn $name() {
                    super::$name($crate::test::Build::Native)
                }
            )+
        }

        mod wasm {
            $(
                #[test]
                #[ignore = "needs the release wasm from `stellar contract build`"]
                fn $name() {
                    super::$name($crate::test::Build::Wasm)
                }
            )+
        }
    };
}
pub(crate) use native_and_wasm;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Variant {
    MlDsa44,
    MlDsa65,
    MlDsa87,
}

pub(crate) const VARIANTS: [Variant; 3] = [Variant::MlDsa44, Variant::MlDsa65, Variant::MlDsa87];

/// A public key and a signature, both encoded as FIPS 204 specifies.
pub(crate) struct Signed {
    pub public_key: Vec<u8>,
    pub signature: Vec<u8>,
}

/// Signs `msg` under `ctx` with RustCrypto `ml-dsa`, deterministically, from a
/// seed of 32 copies of `seed`.
pub(crate) fn sign(variant: Variant, seed: u8, msg: &[u8], ctx: &[u8]) -> Signed {
    match variant {
        Variant::MlDsa44 => sign_with::<MlDsa44>(seed, msg, ctx),
        Variant::MlDsa65 => sign_with::<MlDsa65>(seed, msg, ctx),
        Variant::MlDsa87 => sign_with::<MlDsa87>(seed, msg, ctx),
    }
}

fn sign_with<P: MlDsaParams>(seed: u8, msg: &[u8], ctx: &[u8]) -> Signed {
    let key = SigningKey::<P>::from_seed(&B32::from([seed; 32]));
    let expanded = key.expanded_key();
    let signature = expanded
        .sign_deterministic(msg, ctx)
        .expect("signing failed");
    Signed {
        public_key: expanded.verifying_key().encode().to_vec(),
        signature: signature.encode().to_vec(),
    }
}

pub(crate) fn env() -> Env {
    Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    })
}

pub(crate) fn bytes(e: &Env, data: &[u8]) -> Bytes {
    Bytes::from_slice(e, data)
}

/// `key_data` for `public_key`: its `sha256`, as the `Bytes` a smart account
/// stores in `Signer::External`.
pub(crate) fn commitment(e: &Env, public_key: &[u8]) -> Bytes {
    e.crypto().sha256(&bytes(e, public_key)).to_bytes().into()
}

/// `sig_data` as a smart account passes it: the XDR of [`SigData`].
pub(crate) fn sig_data(e: &Env, public_key: &[u8], signature: &[u8]) -> Bytes {
    SigData {
        public_key: bytes(e, public_key),
        signature: bytes(e, signature),
    }
    .to_xdr(e)
}

/// What a `try_` client returns when the call failed with a host error.
///
/// `try_call` passes `Contract` errors through but narrows every other
/// recoverable host error to `Error(Context, InvalidAction)`, so the
/// `Error(Crypto, InvalidInput)` of a failed ML-DSA check is not visible in
/// the result. [`host_rejection`] reads it from the diagnostic events.
fn narrowed_host_error() -> Error {
    Error::from_type_and_code(ScErrorType::Context, ScErrorCode::InvalidAction)
}

/// Asserts that `result` is a failed call narrowed by `try_call`, and returns
/// the first `error` diagnostic event of the call: its error and its message.
pub(crate) fn first_error<T: Debug, C: Debug>(
    e: &Env,
    result: Result<Result<T, C>, Result<Error, InvokeError>>,
) -> (ScError, String) {
    match result {
        Err(Ok(err)) if err == narrowed_host_error() => {}
        other => panic!("expected a narrowed host error, got {other:?}"),
    }
    let events = e.host().get_diagnostic_events().expect("diagnostic events");
    for host_event in events.0.iter() {
        let ContractEventBody::V0(body) = &host_event.event.body;
        let is_error =
            matches!(body.topics.first(), Some(ScVal::Symbol(s)) if s.as_slice() == b"error");
        if !is_error {
            continue;
        }
        let Some(ScVal::Error(error)) = body.topics.get(1) else {
            panic!("error event without an error: {body:?}");
        };
        let message = match &body.data {
            ScVal::Vec(Some(items)) => items.first(),
            data => Some(data),
        };
        return match message {
            Some(ScVal::String(m)) => (error.clone(), m.to_utf8_string_lossy()),
            other => panic!("error event without a message: {other:?}"),
        };
    }
    panic!("no error diagnostic event")
}

/// The message of a Rust panic in the contract, which the test host logs as a
/// diagnostic event, or `None` when there is none. A wasm build loses the
/// message and traps as unreachable.
pub(crate) fn caught_panic(e: &Env) -> Option<String> {
    let events = e.host().get_diagnostic_events().expect("diagnostic events");
    for host_event in events.0.iter() {
        let ContractEventBody::V0(body) = &host_event.event.body;
        let is_log =
            matches!(body.topics.first(), Some(ScVal::Symbol(s)) if s.as_slice() == b"log");
        let ScVal::Vec(Some(items)) = &body.data else {
            continue;
        };
        if let (true, Some(ScVal::String(m))) = (is_log, items.first()) {
            let m = m.to_utf8_string_lossy();
            if let Some(rest) = m.strip_prefix("caught panic '") {
                let end = rest.rfind("' from contract function").unwrap_or(rest.len());
                return Some(rest[..end].into());
            }
        }
    }
    None
}

/// Asserts that `result` is a failed call whose first error was
/// `Error(Crypto, InvalidInput)`, and returns that error's message, such as
/// "failed verification".
pub(crate) fn host_rejection<T: Debug, C: Debug>(
    e: &Env,
    result: Result<Result<T, C>, Result<Error, InvokeError>>,
) -> String {
    let (error, message) = first_error(e, result);
    assert_eq!(
        error,
        ScError::Crypto(ScErrorCode::InvalidInput),
        "{message}"
    );
    message
}

pub(crate) const HASH: [u8; 32] = [7; 32];

/// A signature over [`HASH`] under [`CONTEXT`] from the key with seed byte 1.
pub(crate) fn signed(variant: Variant) -> Signed {
    sign(variant, 1, &HASH, CONTEXT)
}
