import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';

import { SCHEMES, generateKey, verify, type Scheme } from '@stellar-pq-kit/core';
import { nidoV1 } from '@stellar-pq-kit/formats';
import { ScMapEntry, ScVal } from '@stellar/stellar-sdk/xdr';

const HASH = new Uint8Array(32).fill(7);

const seed = (byte: number) => new Uint8Array(32).fill(byte);
const toHex = (b: Uint8Array) => Buffer.from(b).toString('hex');

function signed(scheme: Scheme) {
  const key = generateKey(scheme, { seed: seed(1) });
  return { publicKey: key.publicKey, signature: key.sign(HASH, nidoV1.context, { deterministic: true }) };
}

// XDR written out by hand from Stellar-contract.x: SCV_BYTES = 13,
// SCV_SYMBOL = 15, SCV_MAP = 17; variable-length data is padded to 4 bytes.
const u32 = (n: number) => {
  const b = Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
};
const varOpaque = (data: Uint8Array) =>
  Buffer.concat([u32(data.length), data, Buffer.alloc((4 - (data.length % 4)) % 4)]);
const symbol = (name: string) => Buffer.concat([u32(15), varOpaque(Buffer.from(name, 'ascii'))]);
const bytes = (data: Uint8Array) => Buffer.concat([u32(13), varOpaque(data)]);
const map = (...entries: Buffer[]) => Buffer.concat([u32(17), u32(1), u32(entries.length / 2), ...entries]);

const entry = (key: ScVal, val: ScVal) => new ScMapEntry({ key, val });

test('context is the 13 ASCII bytes nido-mldsa-v1, as a fresh copy', () => {
  assert.equal(toHex(nidoV1.context), Buffer.from('nido-mldsa-v1', 'ascii').toString('hex'));
  assert.equal(nidoV1.context.length, 13);
  nidoV1.context.fill(0);
  assert.equal(Buffer.from(nidoV1.context).toString('ascii'), 'nido-mldsa-v1');
});

test('schemes lists all three', () => {
  assert.deepEqual(nidoV1.schemes, ['ml-dsa-44', 'ml-dsa-65', 'ml-dsa-87']);
});

test('keyData is the sha256 of the public key', () => {
  for (const scheme of SCHEMES) {
    const { publicKey } = signed(scheme);
    const keyData = nidoV1.keyData(publicKey);
    assert.equal(keyData.length, 32);
    assert.equal(toHex(keyData), createHash('sha256').update(publicKey).digest('hex'), scheme);
  }
});

test('keyData throws for a public key of no scheme', () => {
  assert.throws(() => nidoV1.keyData(new Uint8Array(32)), { name: 'RangeError', message: 'no ML-DSA public key is 32 bytes' });
});

test('encodeSigData writes the SigData map byte for byte', () => {
  for (const scheme of SCHEMES) {
    const { publicKey, signature } = signed(scheme);
    const expected = map(symbol('public_key'), bytes(publicKey), symbol('signature'), bytes(signature));
    assert.equal(toHex(nidoV1.encodeSigData(publicKey, signature)), expected.toString('hex'), scheme);
  }
});

test('decodeSigData reads back what encodeSigData writes', () => {
  for (const scheme of SCHEMES) {
    const { publicKey, signature } = signed(scheme);
    const decoded = nidoV1.decodeSigData(nidoV1.encodeSigData(publicKey, signature));
    assert.equal(decoded.scheme, scheme);
    assert.equal(toHex(decoded.publicKey), toHex(publicKey), scheme);
    assert.equal(toHex(decoded.signature), toHex(signature), scheme);
    assert.equal(verify(scheme, decoded.publicKey, HASH, decoded.signature, nidoV1.context), true, scheme);
  }
});

test('encodeSigData throws for a public key and signature of different schemes', () => {
  const a = signed('ml-dsa-44');
  const b = signed('ml-dsa-65');
  assert.throws(() => nidoV1.encodeSigData(a.publicKey, b.signature), {
    message: 'ml-dsa-44 public key with a ml-dsa-65 signature',
  });
  assert.throws(() => nidoV1.encodeSigData(a.publicKey, a.signature.subarray(1)), RangeError);
});

/** Matches the error for input the XDR decoder rejects, with its cause. */
const notXdr = (cause: RegExp) => (err: unknown) => {
  assert.ok(err instanceof Error);
  assert.equal(err.message, 'sig_data: not the XDR of an SCVal');
  assert.ok(err.cause instanceof Error);
  assert.match(err.cause.message, cause);
  return true;
};

test('decodeSigData throws on input that is not the XDR of an SCVal', () => {
  const { publicKey, signature } = signed('ml-dsa-44');
  const good = nidoV1.encodeSigData(publicKey, signature);
  const truncated = good.subarray(0, good.length - 1);
  const trailing = new Uint8Array([...good, 0, 0, 0, 0]);
  assert.throws(() => nidoV1.decodeSigData(new Uint8Array(0)), notXdr(/incomplete XDR data at offset 0/));
  assert.throws(() => nidoV1.decodeSigData(truncated), notXdr(/incomplete XDR data/));
  assert.throws(() => nidoV1.decodeSigData(trailing), notXdr(/trailing 4 byte\(s\) after XDR value/));
  assert.throws(() => nidoV1.decodeSigData(u32(99)), notXdr(/unknown enum value 99/));
});

test('decodeSigData throws on non-zero XDR padding', () => {
  // An ML-DSA-65 signature is 3309 bytes, so 3 padding bytes end the encoding.
  const { publicKey, signature } = signed('ml-dsa-65');
  const good = nidoV1.encodeSigData(publicKey, signature);
  const bad = good.slice();
  bad[bad.length - 1] = 1;
  assert.equal(good.at(-1), 0);
  assert.throws(() => nidoV1.decodeSigData(bad), notXdr(/value\[1\]\.val\.scvBytes\.bytes: non-zero XDR padding/));
});

test('decodeSigData throws for an SCVal that is not a map', () => {
  const { publicKey } = signed('ml-dsa-44');
  assert.throws(() => nidoV1.decodeSigData(ScVal.scvBytes(publicKey).toXdr()), {
    message: 'sig_data: expected an SCMap, got scvBytes',
  });
  assert.throws(() => nidoV1.decodeSigData(ScVal.scvMap(null).toXdr()), {
    message: 'sig_data: the SCMap is absent',
  });
});

test('decodeSigData throws on an extra field, which the contract would skip', () => {
  const { publicKey, signature } = signed('ml-dsa-44');
  const sigData = ScVal.scvMap([
    entry(ScVal.scvSymbol('public_key'), ScVal.scvBytes(publicKey)),
    entry(ScVal.scvSymbol('signature'), ScVal.scvBytes(signature)),
    entry(ScVal.scvSymbol('zz'), ScVal.scvBytes(new Uint8Array(1))),
  ]).toXdr();
  assert.throws(() => nidoV1.decodeSigData(sigData), { message: 'sig_data: extra fields' });
});

test('decodeSigData throws on a missing field', () => {
  const { publicKey, signature } = signed('ml-dsa-44');
  const cases: [ScMapEntry[], string][] = [
    [[], 'sig_data: missing field public_key'],
    [[entry(ScVal.scvSymbol('public_key'), ScVal.scvBytes(publicKey))], 'sig_data: missing field signature'],
    [[entry(ScVal.scvSymbol('signature'), ScVal.scvBytes(signature))], 'sig_data: expected the Symbol key public_key'],
  ];
  for (const [entries, message] of cases) {
    assert.throws(() => nidoV1.decodeSigData(ScVal.scvMap(entries).toXdr()), { message });
  }
});

test('decodeSigData throws on keys out of order, repeated or not Symbols', () => {
  const { publicKey, signature } = signed('ml-dsa-44');
  const pk = ScVal.scvBytes(publicKey);
  const sig = ScVal.scvBytes(signature);
  const cases: [ScMapEntry[], string][] = [
    [
      [entry(ScVal.scvSymbol('signature'), sig), entry(ScVal.scvSymbol('public_key'), pk)],
      'sig_data: expected the Symbol key public_key',
    ],
    [
      [entry(ScVal.scvSymbol('public_key'), pk), entry(ScVal.scvSymbol('public_key'), pk)],
      'sig_data: expected the Symbol key signature',
    ],
    [
      [entry(ScVal.scvString('public_key'), pk), entry(ScVal.scvSymbol('signature'), sig)],
      'sig_data: expected the Symbol key public_key',
    ],
    [
      [entry(ScVal.scvSymbol('public_keys'), pk), entry(ScVal.scvSymbol('signature'), sig)],
      'sig_data: expected the Symbol key public_key',
    ],
  ];
  for (const [entries, message] of cases) {
    assert.throws(() => nidoV1.decodeSigData(ScVal.scvMap(entries).toXdr()), { message });
  }
});

test('decodeSigData throws on values that are not Bytes', () => {
  const { publicKey, signature } = signed('ml-dsa-44');
  const asString = ScVal.scvString(Buffer.from(signature).toString('hex'));
  const sigData = ScVal.scvMap([
    entry(ScVal.scvSymbol('public_key'), ScVal.scvBytes(publicKey)),
    entry(ScVal.scvSymbol('signature'), asString),
  ]).toXdr();
  assert.throws(() => nidoV1.decodeSigData(sigData), { message: 'sig_data: signature is not Bytes' });
});

test('decodeSigData throws on lengths of no scheme or of different schemes', () => {
  const a = signed('ml-dsa-44');
  const b = signed('ml-dsa-87');
  const encode = (publicKey: Uint8Array, signature: Uint8Array) =>
    ScVal.scvMap([
      entry(ScVal.scvSymbol('public_key'), ScVal.scvBytes(publicKey)),
      entry(ScVal.scvSymbol('signature'), ScVal.scvBytes(signature)),
    ]).toXdr();
  assert.throws(() => nidoV1.decodeSigData(encode(a.publicKey, b.signature)), {
    message: 'ml-dsa-44 public key with a ml-dsa-87 signature',
  });
  assert.throws(() => nidoV1.decodeSigData(encode(a.publicKey.subarray(1), a.signature)), {
    name: 'RangeError',
    message: 'no ML-DSA public key is 1311 bytes',
  });
  assert.throws(() => nidoV1.decodeSigData(encode(a.publicKey, new Uint8Array(0))), {
    name: 'RangeError',
    message: 'no ML-DSA signature is 0 bytes',
  });
});
