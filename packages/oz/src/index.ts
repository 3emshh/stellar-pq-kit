/**
 * Signs OpenZeppelin smart account auth entries with ML-DSA keys through
 * `smart-account-kit`. Testnet only; not audited.
 *
 * Each ML-DSA key becomes an External signer of the verifier contract, with
 * `key_data` and `sig_data` in the nido-v1 format of `@stellar-pq-kit/formats`.
 *
 * @packageDocumentation
 */

import type { SigningKey } from '@stellar-pq-kit/core';
import { nidoV1 } from '@stellar-pq-kit/formats';
import { SorobanAuthorizationEntry } from '@stellar/stellar-sdk/xdr';
import {
  computeEntryAuthDigest,
  createExternalSigner,
  signAuthEntryWithSigners,
  type AuthDigestSigner,
  type AuthEntryInput,
} from 'smart-account-kit';

/** Options for {@link signOzEntry}. */
export interface SignOzEntryOptions<E extends AuthEntryInput> {
  /** Network passphrase the entry will be submitted on. */
  networkPassphrase: string;
  /** The digest scheme of the smart account's code. Only `preimage-v1` for now. */
  authDigestScheme: 'preimage-v1';
  /** Context rule ids bound into the auth digest. */
  contextRuleIds: number[];
  /**
   * Signature expiration ledger, an integer from 1 to 4294967295. Optional
   * when the entry already has a non-zero `signatureExpirationLedger`; must
   * equal it when both are set.
   */
  expiration?: number;
  /** Address (C...) of the ML-DSA verifier contract. */
  verifier: string;
  /** Other signers for the same entry, such as a smart-account-kit `Ed25519Signer`. */
  extraSigners?: readonly AuthDigestSigner[];
  /** Called with the entry before anything is signed. Signing goes ahead only if it returns `true`. */
  approve?: (entry: E) => boolean | Promise<boolean>;
}

const MAX_U32 = 0xffffffff;

const toHex = (bytes: Uint8Array) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');

const equalBytes = (a: Uint8Array, b: Uint8Array) =>
  a.length === b.length && a.every((byte, i) => byte === b[i]);

/** The non-zero `signatureExpirationLedger` of an address-credential entry, if any. */
function entryExpiration(entry: AuthEntryInput): number | undefined {
  const decoded = typeof entry === 'string' ? SorobanAuthorizationEntry.fromXdr(entry, 'base64') : entry;
  const credentials = decoded.credentials;
  let ledger: number;
  switch (credentials.type) {
    case 'sorobanCredentialsAddress':
      ledger = credentials.address.signatureExpirationLedger;
      break;
    case 'sorobanCredentialsAddressV2':
      ledger = credentials.addressV2.signatureExpirationLedger;
      break;
    case 'sorobanCredentialsAddressWithDelegates':
      ledger = credentials.addressWithDelegates.addressCredentials.signatureExpirationLedger;
      break;
    default:
      return undefined;
  }
  return ledger === 0 ? undefined : ledger;
}

function resolveExpiration(entry: AuthEntryInput, requested: number | undefined): number {
  if (requested !== undefined && !(Number.isInteger(requested) && requested >= 1 && requested <= MAX_U32)) {
    throw new RangeError(`expiration must be an integer from 1 to ${MAX_U32}, got ${String(requested)}`);
  }
  const existing = entryExpiration(entry);
  if (requested !== undefined && existing !== undefined && requested !== existing) {
    throw new Error(`expiration ${requested} differs from the entry's signatureExpirationLedger ${existing}`);
  }
  const expiration = requested ?? existing;
  if (expiration === undefined) {
    throw new Error('no expiration: pass one, or sign an entry with a non-zero signatureExpirationLedger');
  }
  return expiration;
}

/**
 * Signs a smart account auth entry with ML-DSA keys and any extra signers, and
 * returns what smart-account-kit's `signAuthEntryWithSigners` returns: a signed
 * copy of the entry, as base64 XDR when `entry` is a string.
 *
 * The ML-DSA signers exist only inside this call, and each signs only the
 * auth digest this function computed from the entry and the options.
 */
export function signOzEntry(
  entry: SorobanAuthorizationEntry,
  keys: readonly SigningKey[],
  options: SignOzEntryOptions<SorobanAuthorizationEntry>,
): Promise<SorobanAuthorizationEntry>;
export function signOzEntry(
  entry: string,
  keys: readonly SigningKey[],
  options: SignOzEntryOptions<string>,
): Promise<string>;
export async function signOzEntry<E extends AuthEntryInput>(
  entry: E,
  keys: readonly SigningKey[],
  options: SignOzEntryOptions<E>,
): Promise<AuthEntryInput> {
  const { networkPassphrase, authDigestScheme, contextRuleIds, verifier, extraSigners = [], approve } = options;

  if (approve !== undefined && (await approve(entry)) !== true) {
    throw new Error('approve did not return true; nothing was signed');
  }
  if (authDigestScheme !== 'preimage-v1') {
    throw new Error(`authDigestScheme must be preimage-v1, got ${String(authDigestScheme)}`);
  }
  const expiration = resolveExpiration(entry, options.expiration);
  const expected = computeEntryAuthDigest(
    networkPassphrase,
    entry,
    expiration,
    contextRuleIds,
    authDigestScheme,
  ).authDigest;

  const seen = new Set<string>();
  const mlDsaSigners = keys.map((key): AuthDigestSigner => {
    const publicKey = key.publicKey;
    const keyData = nidoV1.keyData(publicKey);
    if (!nidoV1.schemes.includes(key.scheme)) throw new Error(`unsupported scheme: ${String(key.scheme)}`);
    if (seen.has(toHex(keyData))) throw new Error(`two keys have the key_data ${toHex(keyData)}`);
    seen.add(toHex(keyData));
    return {
      signer: createExternalSigner(verifier, keyData),
      signAuthDigest(digest: Buffer): Buffer {
        if (!equalBytes(digest, expected)) {
          throw new Error('refusing to sign a digest other than the one computed for this entry');
        }
        return Buffer.from(nidoV1.encodeSigData(publicKey, key.sign(digest, nidoV1.context)));
      },
    };
  });

  // smart-account-kit keeps one signature per signer identity, so an extra
  // signer with the identity of an ML-DSA signer would replace its signature.
  for (const { signer } of extraSigners) {
    if (signer.tag === 'External' && signer.values[0] === verifier && seen.has(toHex(signer.values[1]))) {
      throw new Error(`an extra signer has the identity of the ML-DSA signer with key_data ${toHex(signer.values[1])}`);
    }
  }

  return signAuthEntryWithSigners(entry, [...mlDsaSigners, ...extraSigners], {
    networkPassphrase,
    authDigestScheme,
    contextRuleIds,
    expiration,
  });
}
