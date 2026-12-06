/**
 * ML-DSA (FIPS 204) keys, signing and verification on top of
 * `@noble/post-quantum`. Testnet only; not audited.
 *
 * Only pure ML-DSA (FIPS 204 Algorithm 2), never HashML-DSA. Every call takes
 * an explicit `context` of 0 to 255 bytes; there is no default, because noble
 * falls back to the empty context when none is passed.
 *
 * @packageDocumentation
 */

import { abytes, copyBytes } from '@noble/hashes/utils.js';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

/** An ML-DSA parameter set. */
export type Scheme = 'ml-dsa-44' | 'ml-dsa-65' | 'ml-dsa-87';

/** The three schemes, from the smallest keys to the largest. */
export const SCHEMES: readonly Scheme[] = Object.freeze(['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']);

/** Options for {@link generateKey}. */
export interface GenerateKeyOptions {
  /** 32 bytes for a deterministic key. Omit it for a random key. */
  seed?: Uint8Array;
}

/** Options for {@link SigningKey.sign}. */
export interface SignOptions {
  /**
   * `true` for deterministic signing (noble `extraEntropy: false`), meant
   * for tests and fixtures. Omitted or `false`: hedged signing with 32 fresh
   * random bytes.
   */
  deterministic?: boolean;
}

/** An ML-DSA key pair. The secret key never leaves the object. */
export interface SigningKey {
  readonly scheme: Scheme;
  /** The encoded public key. Each read returns a fresh copy. */
  readonly publicKey: Uint8Array;
  /**
   * Signs `message` under `context` with pure ML-DSA, then verifies the
   * signature and throws if it does not verify.
   */
  sign(message: Uint8Array, context: Uint8Array, opts?: SignOptions): Uint8Array;
}

// Lengths as in contracts/ml-dsa-verifier/src/lib.rs.
const PARAMS = {
  'ml-dsa-44': { dsa: ml_dsa44, publicKey: 1312, signature: 2420 },
  'ml-dsa-65': { dsa: ml_dsa65, publicKey: 1952, signature: 3309 },
  'ml-dsa-87': { dsa: ml_dsa87, publicKey: 2592, signature: 4627 },
} as const;

const SEED_LENGTH = 32;
const MAX_CONTEXT_LENGTH = 255;

function params(scheme: Scheme) {
  if (typeof scheme !== 'string' || !Object.hasOwn(PARAMS, scheme)) {
    throw new TypeError(`unknown scheme: ${String(scheme)}`);
  }
  return PARAMS[scheme];
}

function checkContext(context: Uint8Array): void {
  abytes(context, undefined, 'context');
  if (context.length > MAX_CONTEXT_LENGTH) {
    throw new RangeError(`context is ${context.length} bytes, at most 255 allowed`);
  }
}

/**
 * Creates an ML-DSA key pair: from `opts.seed` when given, which must be 32
 * bytes, and from 32 random bytes otherwise.
 */
export function generateKey(scheme: Scheme, opts: GenerateKeyOptions = {}): SigningKey {
  const { dsa } = params(scheme);
  const seed = opts.seed === undefined ? undefined : abytes(opts.seed, SEED_LENGTH, 'seed');
  const { publicKey, secretKey } = dsa.keygen(seed);
  return Object.freeze({
    scheme,
    get publicKey() {
      return copyBytes(publicKey);
    },
    sign(message: Uint8Array, context: Uint8Array, opts: SignOptions = {}): Uint8Array {
      abytes(message, undefined, 'message');
      checkContext(context);
      const signature = dsa.sign(
        message,
        secretKey,
        opts.deterministic === true ? { context, extraEntropy: false } : { context },
      );
      if (!dsa.verify(signature, message, publicKey, { context })) {
        throw new Error(`${scheme} signature did not verify`);
      }
      return signature;
    },
  });
}

/**
 * Returns whether `signature` is a valid pure ML-DSA signature over `message`
 * under `context`. Throws when `publicKey` is not the length `scheme` needs or
 * `context` is over 255 bytes; returns `false` for a signature of the wrong
 * length.
 */
export function verify(
  scheme: Scheme,
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
  context: Uint8Array,
): boolean {
  const p = params(scheme);
  abytes(publicKey, p.publicKey, 'publicKey');
  abytes(message, undefined, 'message');
  abytes(signature, undefined, 'signature');
  checkContext(context);
  if (signature.length !== p.signature) return false;
  return p.dsa.verify(signature, message, publicKey, { context });
}

/** Returns the scheme of an encoded public key, from its length. */
export function schemeOfPublicKey(publicKey: Uint8Array): Scheme {
  abytes(publicKey, undefined, 'publicKey');
  for (const scheme of SCHEMES) {
    if (PARAMS[scheme].publicKey === publicKey.length) return scheme;
  }
  throw new RangeError(`no ML-DSA public key is ${publicKey.length} bytes`);
}

/** Returns the scheme of an encoded signature, from its length. */
export function schemeOfSignature(signature: Uint8Array): Scheme {
  abytes(signature, undefined, 'signature');
  for (const scheme of SCHEMES) {
    if (PARAMS[scheme].signature === signature.length) return scheme;
  }
  throw new RangeError(`no ML-DSA signature is ${signature.length} bytes`);
}
