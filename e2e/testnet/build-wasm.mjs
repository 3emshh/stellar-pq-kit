// Builds the three contracts the testnet run deploys:
// - multisig-account-example and multisig-ed25519-verifier-example from
//   OpenZeppelin stellar-contracts v0.9.0-rc.1, cloned into .deps/;
// - the ML-DSA verifier from this repository's release build.
// Writes .deps/build.json with the sha256 and source commit of each wasm.
//
// Usage, from the repository root: node e2e/testnet/build-wasm.mjs

import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { assertTestnet, here, repoPath, root, run, sha256Hex, writeJson } from './lib.mjs';

const OZ_URL = 'https://github.com/OpenZeppelin/stellar-contracts';
const OZ_TAG = 'v0.9.0-rc.1';
const OZ_COMMIT = '1f88887cacd8b4788226db406dbee32527293858';
const deps = join(here, '.deps');
const oz = join(deps, 'stellar-contracts');

await assertTestnet();

if (!existsSync(oz)) {
  run('git', ['clone', '--depth', '1', '--branch', OZ_TAG, '-c', 'advice.detachedHead=false', OZ_URL, oz], {
    cwd: here,
  });
}
const git = (cwd, ...args) => run('git', args, { cwd }).stdout;
const ozHead = git(oz, 'rev-parse', 'HEAD');
if (ozHead !== OZ_COMMIT || git(oz, 'rev-parse', `${OZ_TAG}^{commit}`) !== ozHead) {
  throw new Error(`.deps/stellar-contracts HEAD is ${ozHead}, expected ${OZ_TAG} at ${OZ_COMMIT}`);
}
if (git(oz, 'status', '--porcelain') !== '') throw new Error('.deps/stellar-contracts has local changes');

for (const pkg of ['multisig-account-example', 'multisig-ed25519-verifier-example']) {
  run('stellar', ['contract', 'build', '--locked', '--package', pkg], { cwd: oz });
}

// The verifier is built from the committed sources only.
if (git(root, 'status', '--porcelain', '--', 'contracts', 'Cargo.toml', 'Cargo.lock') !== '') {
  throw new Error('contracts/, Cargo.toml or Cargo.lock has uncommitted changes');
}
run('stellar', ['contract', 'build', '--locked'], { cwd: root });

const release = (dir, name) => join(dir, 'target', 'wasm32v1-none', 'release', `${name}.wasm`);
const source = (repo, tag, commit) => ({ repository: repo, ...(tag ? { tag } : {}), commit });
const ozSource = source(OZ_URL, OZ_TAG, ozHead);
const wasms = {
  account: { path: release(oz, 'multisig_account_example'), package: 'multisig-account-example', source: ozSource },
  ed25519_verifier: {
    path: release(oz, 'multisig_ed25519_verifier_example'),
    package: 'multisig-ed25519-verifier-example',
    source: ozSource,
  },
  ml_dsa_verifier: {
    path: release(root, 'ml_dsa_verifier'),
    package: 'ml-dsa-verifier',
    source: source('stellar-pq-kit', undefined, git(root, 'rev-parse', 'HEAD')),
  },
};

const build = {
  stellar_cli: run('stellar', ['--version']).stdout.split(/\r?\n/)[0],
  rustc: run('rustc', ['--version']).stdout,
  command: 'stellar contract build --locked',
  wasm: {},
};
for (const [name, w] of Object.entries(wasms)) {
  const bytes = readFileSync(w.path);
  build.wasm[name] = { file: repoPath(w.path), package: w.package, size: bytes.length, sha256: sha256Hex(bytes), source: w.source };
  console.log(`${name} ${build.wasm[name].sha256} ${w.source.commit}`);
}
writeJson(join(deps, 'build.json'), build);
console.log('wrote e2e/testnet/.deps/build.json');
