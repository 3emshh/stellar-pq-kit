// Unit tests for lib.mjs that need no network: the seed folder guard and the
// check of the negative run.
//
// Usage, from the repository root: npm run build && node --test e2e/testnet/lib.test.mjs

import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, symlinkSync } from 'node:fs';
import { join } from 'node:path';
import { test } from 'node:test';
import { here, isInside, keyDir, readJson, root, verifierRejected } from './lib.mjs';

test('isInside compares real paths', () => {
  assert.equal(isInside(root, root), true);
  assert.equal(isInside(root, join(root, 'not', 'created', 'yet')), true);
  // A folder whose name starts with two dots is inside.
  assert.equal(isInside(root, join(root, '..pqkit')), true);
  assert.equal(isInside(root, join(root, '..')), false);
  assert.equal(isInside(root, join(root, '..', 'sibling')), false);
  assert.equal(isInside(root, `${root}-sibling`), false);

  // A link outside a folder that points into it is inside. target/ is
  // ignored by git.
  mkdirSync(join(root, 'target'), { recursive: true });
  const tmp = mkdtempSync(join(root, 'target', 'e2e-lib-test-'));
  try {
    const repo = join(tmp, 'repo');
    mkdirSync(join(repo, 'seeds'), { recursive: true });
    const link = join(tmp, 'link');
    symlinkSync(join(repo, 'seeds'), link, 'junction');
    assert.equal(isInside(repo, link), true);
    assert.equal(isInside(repo, join(link, 'new')), true);
    assert.equal(isInside(join(repo, 'seeds'), repo), false);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('keyDir refuses a folder inside the repository', () => {
  const saved = process.env.PQKIT_E2E_KEY_DIR;
  try {
    for (const dir of [root, join(root, '..pqkit'), join(root, 'e2e', 'keys')]) {
      process.env.PQKIT_E2E_KEY_DIR = dir;
      assert.throws(() => keyDir(), { message: `the ML-DSA seed folder ${dir} is inside the repository` });
    }
    process.env.PQKIT_E2E_KEY_DIR = join(root, '..', 'pqkit-seeds');
    assert.equal(keyDir(), join(root, '..', 'pqkit-seeds'));
  } finally {
    if (saved === undefined) delete process.env.PQKIT_E2E_KEY_DIR;
    else process.env.PQKIT_E2E_KEY_DIR = saved;
  }
});

test('verifierRejected finds the verifier error in the stored negative run', () => {
  const deployments = readJson(join(here, 'deployments.json'));
  const ml = deployments.contracts.ml_dsa_verifier.id;
  const events = readJson(join(here, 'results', 'negative.json')).run.chain.diagnostic_events;
  assert.equal(verifierRejected(events, ml), true);
  // The same events, but for another contract, or without the message.
  assert.equal(verifierRejected(events, deployments.contracts.ed25519_verifier.id), false);
  const otherMessage = events.map((e) =>
    Array.isArray(e.data) && e.data[0] === 'failed verification' ? { ...e, data: ['other', ...e.data.slice(1)] } : e,
  );
  assert.equal(verifierRejected(otherMessage, ml), false);
  assert.equal(verifierRejected([], ml), false);
  assert.equal(verifierRejected(undefined, ml), false);
});
