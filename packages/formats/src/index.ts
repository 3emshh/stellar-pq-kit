/**
 * Signer formats for `contracts/ml-dsa-verifier`. Testnet only; not audited.
 *
 * @packageDocumentation
 */

import { sha256 } from '@noble/hashes/sha2.js';
import { abytes, copyBytes } from '@noble/hashes/utils.js';
import { SCHEMES, schemeOfPublicKey, schemeOfSignature, type Scheme } from '@stellar-pq-kit/core';
import { ScMapEntry, ScVal } from '@stellar/stellar-sdk/xdr';

/** A public key and a signature of the same scheme, decoded from `sig_data`. */
export interface SigData {
  readonly scheme: Scheme;
  readonly publicKey: Uint8Array;
  readonly signature: Uint8Array;
}

/** How a signer's key and signature are passed to the verifier contract. */
export interface Profile {
  /** The ML-DSA context every signature must use. Each read returns a fresh copy. */
  readonly context: Uint8Array;
  /** The schemes the contract accepts. */
  readonly schemes: readonly Scheme[];
  /** The `key_data` a smart account stores for `publicKey`. */
  keyData(publicKey: Uint8Array): Uint8Array;
  /** The `sig_data` the contract's `verify` takes. */
  encodeSigData(publicKey: Uint8Array, signature: Uint8Array): Uint8Array;
  /** Reads `sig_data` back. Accepts only what `encodeSigData` writes. */
  decodeSigData(sigData: Uint8Array): SigData;
}

const ascii = (text: string) => Uint8Array.from(text, (c) => c.charCodeAt(0));

const equal = (a: Uint8Array, b: Uint8Array) =>
  a.length === b.length && a.every((byte, i) => byte === b[i]);

// `CONTEXT` in contracts/ml-dsa-verifier/src/lib.rs.
const NIDO_V1_CONTEXT = ascii('nido-mldsa-v1');

// The fields of `SigData` in lib.rs. A `#[contracttype]` struct is an SCMap
// with one Symbol key per field, sorted by key.
const PUBLIC_KEY = 'public_key';
const SIGNATURE = 'signature';

function sameScheme(publicKey: Uint8Array, signature: Uint8Array): Scheme {
  const scheme = schemeOfPublicKey(publicKey);
  const signatureScheme = schemeOfSignature(signature);
  if (signatureScheme !== scheme) {
    throw new Error(`${scheme} public key with a ${signatureScheme} signature`);
  }
  return scheme;
}

/** Returns the bytes of a map entry with Symbol key `name` and a Bytes value. */
function field(entry: ScMapEntry | undefined, name: string): Uint8Array {
  if (entry === undefined) throw new Error(`sig_data: missing field ${name}`);
  const { key, val } = entry;
  if (key.type !== 'scvSymbol' || !equal(key.sym.bytes, ascii(name))) {
    throw new Error(`sig_data: expected the Symbol key ${name}`);
  }
  if (val.type !== 'scvBytes') throw new Error(`sig_data: ${name} is not Bytes`);
  return copyBytes(val.bytes.value);
}

/**
 * The nido-v1 profile of the verifier contract.
 *
 * - `key_data` is `sha256(public_key)`, 32 bytes.
 * - `sig_data` is the XDR of the contract's `SigData`: an SCMap with the
 *   Symbol keys `public_key` and `signature`, in that order, and Bytes values.
 * - Signatures use pure ML-DSA with the context `nido-mldsa-v1` over the
 *   32-byte auth digest. The context is not final.
 */
export const nidoV1: Profile = Object.freeze({
  get context() {
    return NIDO_V1_CONTEXT.slice();
  },

  schemes: SCHEMES,

  keyData(publicKey: Uint8Array): Uint8Array {
    schemeOfPublicKey(publicKey);
    return sha256(publicKey);
  },

  encodeSigData(publicKey: Uint8Array, signature: Uint8Array): Uint8Array {
    sameScheme(publicKey, signature);
    return ScVal.scvMap([
      new ScMapEntry({ key: ScVal.scvSymbol(PUBLIC_KEY), val: ScVal.scvBytes(copyBytes(publicKey)) }),
      new ScMapEntry({ key: ScVal.scvSymbol(SIGNATURE), val: ScVal.scvBytes(copyBytes(signature)) }),
    ]).toXdr();
  },

  // Stricter than the contract, which skips extra fields with Symbol keys.
  decodeSigData(sigData: Uint8Array): SigData {
    abytes(sigData, undefined, 'sigData');
    let value: ScVal;
    try {
      // Throws on trailing bytes and non-zero padding (@stellar/js-xdr 5).
      value = ScVal.fromXdr(sigData);
    } catch (cause) {
      throw new Error('sig_data: not the XDR of an SCVal', { cause });
    }
    if (value.type !== 'scvMap') throw new Error(`sig_data: expected an SCMap, got ${value.type}`);
    if (value.map === null) throw new Error('sig_data: the SCMap is absent');
    if (value.map.length > 2) throw new Error('sig_data: extra fields');
    const publicKey = field(value.map[0], PUBLIC_KEY);
    const signature = field(value.map[1], SIGNATURE);
    return Object.freeze({ scheme: sameScheme(publicKey, signature), publicKey, signature });
  },
});
