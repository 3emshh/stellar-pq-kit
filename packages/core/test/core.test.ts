import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';

import {
  SCHEMES,
  generateKey,
  schemeOfPublicKey,
  schemeOfSignature,
  verify,
  type Scheme,
} from '@stellar-pq-kit/core';

// The verifier contract's context, contracts/ml-dsa-verifier/src/lib.rs.
const CONTEXT = new TextEncoder().encode('nido-mldsa-v1');
const EMPTY = new Uint8Array(0);
const MESSAGE = new Uint8Array(32).fill(7);

// contracts/ml-dsa-verifier/src/lib.rs
const LENGTHS: Record<Scheme, { publicKey: number; signature: number }> = {
  'ml-dsa-44': { publicKey: 1312, signature: 2420 },
  'ml-dsa-65': { publicKey: 1952, signature: 3309 },
  'ml-dsa-87': { publicKey: 2592, signature: 4627 },
};

const seed = (byte: number) => new Uint8Array(32).fill(byte);
const hex = (s: string) => new Uint8Array(Buffer.from(s, 'hex'));
const toHex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const repoFile = (path: string) => readFileSync(new URL(`../../../${path}`, import.meta.url), 'utf8');
const schemeOfVariant = (variant: number) => `ml-dsa-${variant}` as Scheme;

test('SCHEMES lists the three parameter sets', () => {
  assert.deepEqual(SCHEMES, ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']);
});

test('sign and verify round trip for each scheme', () => {
  for (const scheme of SCHEMES) {
    const key = generateKey(scheme);
    const signature = key.sign(MESSAGE, CONTEXT);
    assert.equal(key.scheme, scheme);
    assert.equal(key.publicKey.length, LENGTHS[scheme].publicKey, scheme);
    assert.equal(signature.length, LENGTHS[scheme].signature, scheme);
    assert.equal(verify(scheme, key.publicKey, MESSAGE, signature, CONTEXT), true, scheme);
  }
});

test('a signature does not verify under another context', () => {
  for (const scheme of SCHEMES) {
    const key = generateKey(scheme, { seed: seed(1) });
    const signature = key.sign(MESSAGE, CONTEXT);
    const other = new TextEncoder().encode('nido-mldsa-v2');
    assert.equal(verify(scheme, key.publicKey, MESSAGE, signature, other), false, scheme);
    assert.equal(verify(scheme, key.publicKey, MESSAGE, signature, EMPTY), false, scheme);
  }
});

test('a signature under the empty context verifies only under the empty context', () => {
  for (const scheme of SCHEMES) {
    const key = generateKey(scheme, { seed: seed(1) });
    const signature = key.sign(MESSAGE, EMPTY);
    assert.equal(verify(scheme, key.publicKey, MESSAGE, signature, EMPTY), true, scheme);
    assert.equal(verify(scheme, key.publicKey, MESSAGE, signature, CONTEXT), false, scheme);
  }
});

test('a signature does not verify for another message', () => {
  for (const scheme of SCHEMES) {
    const key = generateKey(scheme, { seed: seed(1) });
    const signature = key.sign(MESSAGE, CONTEXT);
    const other = MESSAGE.map((byte, i) => (i === 0 ? byte ^ 1 : byte));
    assert.equal(verify(scheme, key.publicKey, other, signature, CONTEXT), false, scheme);
  }
});

test('a signature does not verify under another key of the same scheme', () => {
  for (const scheme of SCHEMES) {
    const signature = generateKey(scheme, { seed: seed(1) }).sign(MESSAGE, CONTEXT);
    const other = generateKey(scheme, { seed: seed(2) });
    assert.equal(verify(scheme, other.publicKey, MESSAGE, signature, CONTEXT), false, scheme);
  }
});

test('verify throws for a public key of another scheme', () => {
  const key44 = generateKey('ml-dsa-44', { seed: seed(1) });
  const signature = key44.sign(MESSAGE, CONTEXT);
  assert.throws(
    () => verify('ml-dsa-65', key44.publicKey, MESSAGE, signature, CONTEXT),
    /publicKey.*expected Uint8Array of length 1952, got length=1312/,
  );
});

test('verify returns false for a signature of the wrong length', () => {
  for (const scheme of SCHEMES) {
    const key = generateKey(scheme, { seed: seed(1) });
    const signature = key.sign(MESSAGE, CONTEXT);
    for (const bad of [signature.subarray(1), new Uint8Array([...signature, 0]), EMPTY]) {
      assert.equal(verify(scheme, key.publicKey, MESSAGE, bad, CONTEXT), false, scheme);
    }
  }
});

test('the same seed gives the same key, another seed another key', () => {
  for (const scheme of SCHEMES) {
    const a = generateKey(scheme, { seed: seed(1) }).publicKey;
    const b = generateKey(scheme, { seed: seed(1) }).publicKey;
    const c = generateKey(scheme, { seed: seed(2) }).publicKey;
    assert.equal(toHex(a), toHex(b), scheme);
    assert.notEqual(toHex(a), toHex(c), scheme);
  }
});

test('generateKey throws for a seed that is not 32 bytes', () => {
  for (const length of [0, 31, 33, 64]) {
    assert.throws(
      () => generateKey('ml-dsa-44', { seed: new Uint8Array(length) }),
      { name: 'RangeError', message: `"seed" expected Uint8Array of length 32, got length=${length}` },
    );
  }
});

test('generateKey throws for an unknown scheme', () => {
  assert.throws(() => generateKey('ml-dsa-99' as Scheme), {
    name: 'TypeError',
    message: 'unknown scheme: ml-dsa-99',
  });
  assert.throws(() => generateKey('toString' as Scheme), { name: 'TypeError' });
});

test('publicKey returns a copy', () => {
  const key = generateKey('ml-dsa-44', { seed: seed(1) });
  const copy = key.publicKey;
  copy.fill(0);
  const signature = key.sign(MESSAGE, CONTEXT);
  assert.notEqual(toHex(key.publicKey), toHex(copy));
  assert.equal(verify('ml-dsa-44', key.publicKey, MESSAGE, signature, CONTEXT), true);
});

test('deterministic signatures are equal, hedged signatures differ', () => {
  for (const scheme of SCHEMES) {
    const key = generateKey(scheme, { seed: seed(1) });
    const d1 = key.sign(MESSAGE, CONTEXT, { deterministic: true });
    const d2 = key.sign(MESSAGE, CONTEXT, { deterministic: true });
    const h1 = key.sign(MESSAGE, CONTEXT);
    const h2 = key.sign(MESSAGE, CONTEXT, { deterministic: false });
    assert.equal(toHex(d1), toHex(d2), scheme);
    assert.notEqual(toHex(h1), toHex(h2), scheme);
    assert.notEqual(toHex(h1), toHex(d1), scheme);
    assert.notEqual(toHex(h2), toHex(d1), scheme);
  }
});

test('the context is required and at most 255 bytes', () => {
  const key = generateKey('ml-dsa-44', { seed: seed(1) });
  const signature = key.sign(MESSAGE, CONTEXT);
  const missing = undefined as unknown as Uint8Array;
  const tooLong = new Uint8Array(256);
  const contextType = { name: 'TypeError', message: '"context" expected Uint8Array, got type=undefined' };
  const contextLength = { name: 'RangeError', message: 'context is 256 bytes, at most 255 allowed' };
  assert.throws(() => key.sign(MESSAGE, missing), contextType);
  assert.throws(() => verify('ml-dsa-44', key.publicKey, MESSAGE, signature, missing), contextType);
  assert.throws(() => key.sign(MESSAGE, tooLong), contextLength);
  assert.throws(() => verify('ml-dsa-44', key.publicKey, MESSAGE, signature, tooLong), contextLength);

  const longest = new Uint8Array(255).fill(1);
  const signed = key.sign(MESSAGE, longest);
  assert.equal(verify('ml-dsa-44', key.publicKey, MESSAGE, signed, longest), true);
});

test('schemeOfPublicKey and schemeOfSignature map each length to its scheme', () => {
  for (const scheme of SCHEMES) {
    const { publicKey, signature } = LENGTHS[scheme];
    assert.equal(schemeOfPublicKey(new Uint8Array(publicKey)), scheme);
    assert.equal(schemeOfSignature(new Uint8Array(signature)), scheme);
  }
});

test('schemeOfPublicKey and schemeOfSignature throw on any other length', () => {
  const lengths = [0, 32, 1311, 1313, 1951, 1953, 2419, 2421, 2591, 2593, 3308, 3310, 4626, 4628];
  for (const length of lengths) {
    assert.throws(() => schemeOfPublicKey(new Uint8Array(length)), {
      name: 'RangeError',
      message: `no ML-DSA public key is ${length} bytes`,
    });
    assert.throws(() => schemeOfSignature(new Uint8Array(length)), {
      name: 'RangeError',
      message: `no ML-DSA signature is ${length} bytes`,
    });
  }
  // A public key length is never a signature length, and the other way round.
  for (const scheme of SCHEMES) {
    assert.throws(() => schemeOfSignature(new Uint8Array(LENGTHS[scheme].publicKey)), RangeError);
    assert.throws(() => schemeOfPublicKey(new Uint8Array(LENGTHS[scheme].signature)), RangeError);
  }
});

interface NobleFile {
  generator: string;
  fixtures: { variant: number; signing: string; public_key: string; message: string; signature: string; context: string }[];
  negative_fixtures: {
    variant: number;
    case: string;
    public_key: string;
    message: string;
    signature: string;
    signed_message: string;
    signed_context: string;
  }[];
}

const noble = JSON.parse(repoFile('fixtures/noble-fixtures.json')) as NobleFile;

test('every noble fixture verifies', () => {
  assert.equal(noble.generator, '@noble/post-quantum 0.7.1');
  assert.equal(noble.fixtures.length, 6);
  for (const f of noble.fixtures) {
    const scheme = schemeOfVariant(f.variant);
    assert.equal(toHex(CONTEXT), f.context);
    const ok = verify(scheme, hex(f.public_key), hex(f.message), hex(f.signature), hex(f.context));
    assert.equal(ok, true, `${scheme} ${f.signing}`);
  }
});

test('no negative noble fixture verifies for its message under the contract context', () => {
  assert.equal(noble.negative_fixtures.length, 6);
  for (const f of noble.negative_fixtures) {
    const name = `${schemeOfVariant(f.variant)} ${f.case}`;
    const [scheme, publicKey, signature] = [schemeOfVariant(f.variant), hex(f.public_key), hex(f.signature)];
    assert.equal(verify(scheme, publicKey, hex(f.message), signature, CONTEXT), false, name);
    // What noble signed does verify, so the rejection above is for the message or context.
    const signed = verify(scheme, publicKey, hex(f.signed_message), signature, hex(f.signed_context));
    assert.equal(signed, true, name);
  }
});

test('keys and deterministic signatures match the noble fixtures', () => {
  // tools/gen-noble-fixtures.mjs uses a seed of 32 copies of the variant number.
  for (const f of noble.fixtures.filter((f) => f.signing === 'deterministic')) {
    const scheme = schemeOfVariant(f.variant);
    const key = generateKey(scheme, { seed: seed(f.variant) });
    assert.equal(toHex(key.publicKey), f.public_key, scheme);
    const signature = key.sign(hex(f.message), CONTEXT, { deterministic: true });
    assert.equal(toHex(signature), f.signature, scheme);
  }
});

interface WycheproofFile {
  algorithm: string;
  numberOfTests: number;
  testGroups: { publicKey: string; tests: { tcId: number; msg: string; sig: string; ctx?: string; result: string }[] }[];
}

test('Wycheproof vectors: valid ones verify, invalid ones do not', () => {
  for (const scheme of SCHEMES) {
    const variant = scheme.slice('ml-dsa-'.length);
    const file = JSON.parse(repoFile(`vectors/mldsa_${variant}_verify_test.json`)) as WycheproofFile;
    assert.equal(file.algorithm, scheme.toUpperCase());
    let seen = 0;
    for (const group of file.testGroups) {
      const publicKey = hex(group.publicKey);
      for (const v of group.tests) {
        seen += 1;
        const name = `${scheme} tcId ${v.tcId}`;
        assert.ok(v.result === 'valid' || v.result === 'invalid', name);
        const [msg, sig, ctx] = [hex(v.msg), hex(v.sig), hex(v.ctx ?? '')];
        if (publicKey.length !== LENGTHS[scheme].publicKey || ctx.length > 255) {
          // Arguments verify refuses: these vectors are all invalid.
          assert.equal(v.result, 'invalid', name);
          assert.throws(() => verify(scheme, publicKey, msg, sig, ctx), RangeError, name);
        } else {
          assert.equal(verify(scheme, publicKey, msg, sig, ctx), v.result === 'valid', name);
        }
      }
    }
    assert.equal(seen, file.numberOfTests, scheme);
  }
});
