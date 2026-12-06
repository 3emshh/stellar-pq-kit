// Writes fixtures/kit-fixtures.json: signatures, key_data and sig_data made
// by @stellar-pq-kit/core and the nido-v1 profile of @stellar-pq-kit/formats,
// for the contract tests in contracts/ml-dsa-verifier/src/test/kit.rs.
//
// Usage, from the repository root: npm ci && npm run build && npm run fixtures:kit

import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { SCHEMES, generateKey } from '@stellar-pq-kit/core';
import { nidoV1 } from '@stellar-pq-kit/formats';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const version = (path) => JSON.parse(readFileSync(join(root, path, 'package.json'), 'utf8')).version;
const generator = [
  ['@stellar-pq-kit/core', 'packages/core'],
  ['@stellar-pq-kit/formats', 'packages/formats'],
  ['@noble/post-quantum', 'node_modules/@noble/post-quantum'],
  ['@stellar/stellar-sdk', 'node_modules/@stellar/stellar-sdk'],
]
  .map(([name, path]) => `${name} ${version(path)}`)
  .join(', ');

const hex = (bytes) => Buffer.from(bytes).toString('hex');
// Public test seed: 32 copies of one byte, as in tools/gen-noble-fixtures.mjs.
const fill = (byte) => new Uint8Array(32).fill(byte);
const variant = (scheme) => Number(scheme.slice('ml-dsa-'.length));

// The verifier receives a 32-byte auth digest as its message.
const message = createHash('sha256').update('stellar-pq-kit kit fixture').digest();
const context = nidoV1.context;

/** Signs `message` under `signContext`, deterministically, with a public test seed. */
function fixture(scheme, signContext) {
  const seed = fill(variant(scheme));
  const key = generateKey(scheme, { seed });
  const signature = key.sign(message, signContext, { deterministic: true });
  return {
    scheme,
    seed: hex(seed),
    public_key: hex(key.publicKey),
    signature: hex(signature),
    key_data: hex(nidoV1.keyData(key.publicKey)),
    sig_data: hex(nidoV1.encodeSigData(key.publicKey, signature)),
  };
}

const out = {
  generator,
  script: 'tools/gen-kit-fixtures.mjs',
  seeds:
    'Every seed here is a public test seed: 32 copies of one byte. ' +
    'Anyone can derive the secret keys. Never use them outside tests.',
  message: hex(message),
  context: hex(context),
  fixtures: SCHEMES.map((scheme) => fixture(scheme, context)),
  // Signed with the empty context, so the contract must reject it.
  negative_fixtures: [{ case: 'empty context', signed_context: '', ...fixture('ml-dsa-44', new Uint8Array(0)) }],
};
writeFileSync(join(root, 'fixtures/kit-fixtures.json'), JSON.stringify(out, null, 2) + '\n');
console.log(
  `wrote ${out.fixtures.length} fixtures and ${out.negative_fixtures.length} negative fixture with ${generator}`,
);
