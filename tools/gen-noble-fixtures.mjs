// Writes ML-DSA fixtures signed by @noble/post-quantum, an implementation
// independent of the RustCrypto `ml-dsa` crate behind the Soroban host.
//
// Usage, from tools/: npm ci --ignore-scripts && npm run fixtures

import { createHash } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { ml_dsa44, ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa.js';

const here = dirname(fileURLToPath(import.meta.url));
const nobleVersion = JSON.parse(
  readFileSync(join(here, 'node_modules/@noble/post-quantum/package.json'), 'utf8'),
).version;

const CONTEXT = new TextEncoder().encode('nido-mldsa-v1');
const hex = (bytes) => Buffer.from(bytes).toString('hex');
const fill = (byte) => new Uint8Array(32).fill(byte);

// The verifier receives a 32-byte auth digest as its message.
const message = createHash('sha256').update('ml-dsa-verifier-prototype noble fixture').digest();

const schemes = [
  [44, ml_dsa44],
  [65, ml_dsa65],
  [87, ml_dsa87],
];

// Signed instead of `message` by the "other message" negative fixtures.
const otherMessage = createHash('sha256')
  .update('ml-dsa-verifier-prototype noble fixture, other message')
  .digest();

const fixtures = [];
// Signatures the verifier must reject when it is called with `message` and
// its own context. `message` is what the verifier receives; `signed_message`
// and `signed_context` are what noble signed.
const negativeFixtures = [];
for (const [variant, scheme] of schemes) {
  const { publicKey, secretKey } = scheme.keygen(fill(variant));
  const signings = [
    ['deterministic', { context: CONTEXT, extraEntropy: false }],
    ['hedged', { context: CONTEXT, extraEntropy: fill(0xa5) }],
  ];
  for (const [signing, opts] of signings) {
    const signature = scheme.sign(message, secretKey, opts);
    if (!scheme.verify(signature, message, publicKey, { context: CONTEXT })) {
      throw new Error(`noble rejected its own ML-DSA-${variant} ${signing} signature`);
    }
    fixtures.push({
      variant,
      signing,
      public_key: hex(publicKey),
      message: hex(message),
      signature: hex(signature),
      context: hex(CONTEXT),
    });
  }

  const negatives = [
    ['empty context', message, new Uint8Array(0)],
    ['other message', otherMessage, CONTEXT],
  ];
  for (const [kase, signedMessage, signedContext] of negatives) {
    const signature = scheme.sign(signedMessage, secretKey, {
      context: signedContext,
      extraEntropy: false,
    });
    if (!scheme.verify(signature, signedMessage, publicKey, { context: signedContext })) {
      throw new Error(`noble rejected its own ML-DSA-${variant} ${kase} signature`);
    }
    if (scheme.verify(signature, message, publicKey, { context: CONTEXT })) {
      throw new Error(`noble accepted the ML-DSA-${variant} ${kase} signature for message`);
    }
    negativeFixtures.push({
      variant,
      case: kase,
      public_key: hex(publicKey),
      message: hex(message),
      signature: hex(signature),
      signed_message: hex(signedMessage),
      signed_context: hex(signedContext),
    });
  }
}

const out = {
  generator: `@noble/post-quantum ${nobleVersion}`,
  script: 'tools/gen-noble-fixtures.mjs',
  fixtures,
  negative_fixtures: negativeFixtures,
};
writeFileSync(join(here, '../fixtures/noble-fixtures.json'), JSON.stringify(out, null, 2) + '\n');
console.log(
  `wrote ${fixtures.length} fixtures and ${negativeFixtures.length} negative fixtures ` +
    `with @noble/post-quantum ${nobleVersion}`,
);
