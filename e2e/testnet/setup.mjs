// Creates the stellar CLI identities and the ML-DSA seeds if they do not
// exist, uploads the three wasm files from build-wasm.mjs, deploys both
// verifiers and one OpenZeppelin account per scenario, funds each account
// with testnet XLM, and writes deployments.json. Steps already recorded in
// deployments.json are skipped.
//
// Usage, from the repository root: node e2e/testnet/setup.mjs

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { nidoV1 } from '@stellar-pq-kit/formats';
import {
  ED25519_SIGNER, FEEPAYER, NETWORK_ARGS, PASSPHRASE, RPC_URL, SCENARIOS, assertTestnet, ensureSeed, hex,
  identityExists, keyDir, loadKey, readJson, root, server, sha256Hex, stellar, stellarAddress, stellarKeypair,
  writeJson, here,
} from './lib.mjs';

// Sent to each account through the native SAC; each run transfers 0.01 XLM.
const FUNDING_STROOPS = '100000000'; // 10 XLM
// The account constructor's rule name, at most 20 bytes (MAX_NAME_SIZE).
const RULE_NAME = 'pqkit-e2e';

await assertTestnet();

const build = readJson(join(here, '.deps', 'build.json'));
if (!build) throw new Error('run node e2e/testnet/build-wasm.mjs first');
for (const [name, w] of Object.entries(build.wasm)) {
  if (sha256Hex(readFileSync(join(root, w.file))) !== w.sha256) {
    throw new Error(`${w.file} changed since build-wasm.mjs; run it again`);
  }
}

// 1. Identities. `keys generate` stores the new key in the CLI config.
for (const name of [FEEPAYER, ED25519_SIGNER]) {
  if (identityExists(name)) continue;
  stellar(['keys', 'generate', name]);
  console.log(`created identity ${name}`);
}
const feepayer = stellarAddress(FEEPAYER);
const funded = await server.getAccount(feepayer).then(() => true, () => false);
if (!funded) {
  stellar(['keys', 'fund', FEEPAYER, '--network', 'testnet']);
  console.log(`funded ${FEEPAYER} ${feepayer}`);
}

// 2. ML-DSA seeds, outside the repository.
for (const scenario of Object.keys(SCENARIOS)) {
  if (ensureSeed(scenario)) console.log(`created the ${scenario} seed file in ${keyDir()}`);
}

const file = join(here, 'deployments.json');
const state = readJson(file, {});
const save = () => writeJson(file, state);

state.network = { rpc_url: RPC_URL, passphrase: PASSPHRASE };
state.stellar_cli = build.stellar_cli;
state.rustc = build.rustc;
state.feepayer = feepayer;
state.ed25519_signer = stellarAddress(ED25519_SIGNER);
state.native_sac ??= stellar(['contract', 'id', 'asset', '--asset', 'native', ...NETWORK_ARGS]).stdout;
save();

const common = ['--source-account', FEEPAYER, ...NETWORK_ARGS];

// 3. Upload each wasm. --optimize=false uploads the bytes that were hashed.
state.wasm ??= {};
for (const [name, w] of Object.entries(build.wasm)) {
  if (state.wasm[name]) {
    if (state.wasm[name].sha256 !== w.sha256) {
      throw new Error(`${name}: deployments.json has another wasm; move deployments.json away to deploy again`);
    }
    continue;
  }
  const r = stellar(['contract', 'upload', '--wasm', join(root, w.file), '--optimize=false', ...common]);
  if (r.stdout !== w.sha256) throw new Error(`${name}: uploaded hash ${r.stdout} differs from sha256 ${w.sha256}`);
  // The CLI sends no transaction when the network already has this wasm.
  const skipped = r.stderr.includes('Skipping install because wasm already installed');
  state.wasm[name] = { ...w, upload_txs: r.txHashes, ...(skipped ? { already_installed: true } : {}) };
  save();
  console.log(`uploaded ${name} ${w.sha256}`);
}

// 4. The verifiers have no constructor.
state.contracts ??= {};
for (const name of ['ed25519_verifier', 'ml_dsa_verifier']) {
  if (state.contracts[name]) continue;
  const r = stellar(['contract', 'deploy', '--wasm-hash', state.wasm[name].sha256, ...common]);
  state.contracts[name] = { id: r.stdout, deploy_txs: r.txHashes };
  save();
  console.log(`deployed ${name} ${r.stdout}`);
}

// 5. One account per scenario. The constructor of multisig-account-example
// takes (name, signers, policies) and adds them as a Default context rule.
const ed = state.contracts.ed25519_verifier.id;
const ml = state.contracts.ml_dsa_verifier.id;
const edKeyData = hex(stellarKeypair(ED25519_SIGNER).rawPublicKey());
state.accounts ??= {};
for (const [scenario, { scheme, ed25519 }] of Object.entries(SCENARIOS)) {
  if (state.accounts[scenario]) continue;
  const mlKeyData = hex(nidoV1.keyData(loadKey(scenario).publicKey));
  const signers = [
    ...(ed25519 ? [{ External: [ed, edKeyData] }] : []),
    { External: [ml, mlKeyData] },
  ];
  const r = stellar([
    'contract', 'deploy', '--wasm-hash', state.wasm.account.sha256, ...common,
    '--', '--name', RULE_NAME, '--signers', JSON.stringify(signers), '--policies', '{}',
  ]);
  state.accounts[scenario] = { id: r.stdout, rule: { name: RULE_NAME, type: 'Default' }, ml_dsa_scheme: scheme, signers, deploy_txs: r.txHashes };
  save();
  console.log(`deployed account ${scenario} ${r.stdout}`);
}

// 6. Fund each account through the native SAC.
for (const [scenario, account] of Object.entries(state.accounts)) {
  if (account.funding_txs) continue;
  const r = stellar([
    'contract', 'invoke', '--contract-id', state.native_sac, ...common, '--',
    'transfer', '--from', FEEPAYER, '--to', account.id, '--amount', FUNDING_STROOPS,
  ]);
  account.funding_stroops = FUNDING_STROOPS;
  account.funding_txs = r.txHashes;
  save();
  console.log(`funded ${scenario} ${account.id}`);
}

console.log('wrote e2e/testnet/deployments.json');
