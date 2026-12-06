// Sends 0.01 XLM through the native Stellar Asset Contract from a scenario's
// smart account to the fee payer, with the auth entry signed by
// `signOzEntry`, and writes results/<scenario>.json.
//
// Usage, from the repository root:
//   node e2e/testnet/run.mjs <mldsa44|mldsa65|mldsa87|hybrid>
//   node e2e/testnet/run.mjs negative
//
// A run simulates in record mode to get the auth entry, signs it, simulates
// again in enforce mode (which runs the account's __check_auth), assembles the
// transaction with that second simulation and submits it.
//
// The negative run signs a valid entry for the mldsa65 account, changes one
// byte of the signature inside sig_data and submits it with the resources of
// the valid entry. It must fail on chain, with the ML-DSA verifier's host
// error `Error(Crypto, InvalidInput)` "failed verification" in the diagnostic
// events.

import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { nidoV1 } from '@stellar-pq-kit/formats';
import { signOzEntry } from '@stellar-pq-kit/oz';
import { Account, Address, Operation, TransactionBuilder, nativeToScVal, rpc, xdr } from '@stellar/stellar-sdk';
import { Ed25519Signer } from 'smart-account-kit';
import {
  CONTEXT_RULE_IDS, ED25519_SIGNER, FEEPAYER, PASSPHRASE, SCENARIOS, assertTestnet, hex, loadKey, readJson, root,
  server, stellarKeypair, verifierRejected, writeJson, here,
} from './lib.mjs';

const TRANSFER_STROOPS = 100000n; // 0.01 XLM
const INCLUSION_FEE = '100';
const AUTH_VALID_LEDGERS = 100;

const version = (path) => JSON.parse(readFileSync(join(root, path, 'package.json'), 'utf8')).version;

const deployments = readJson(join(here, 'deployments.json'));
if (!deployments) throw new Error('run node e2e/testnet/setup.mjs first');

// ---- RPC helpers ----

// Event data can hold a whole sig_data. Long hex strings are cut to their
// first 64 characters; the full values are on chain.
function jsonSafe(value) {
  return JSON.parse(
    JSON.stringify(value, (_, v) => {
      if (typeof v === 'bigint') return v.toString();
      if (v instanceof Uint8Array) v = hex(v);
      else if (v && v.type === 'Buffer' && Array.isArray(v.data)) v = hex(Uint8Array.from(v.data));
      if (typeof v === 'string' && v.length > 256 && /^[0-9a-f]+$/.test(v)) {
        return `${v.slice(0, 64)}... (${v.length / 2} bytes)`;
      }
      return v;
    }),
  );
}

function resources(transactionData) {
  const d = transactionData.build();
  return {
    instructions: d.resources.instructions,
    disk_read_bytes: d.resources.diskReadBytes,
    write_bytes: d.resources.writeBytes,
    resource_fee: d.resourceFee.toString(),
  };
}

async function simulate(tx, authMode) {
  const sim = await server.simulateTransaction(tx, undefined, authMode);
  const summary = { auth_mode: authMode, latest_ledger: sim.latestLedger };
  if (rpc.Api.isSimulationError(sim)) {
    summary.error = sim.error;
    summary.diagnostic_events = jsonSafe(rpc.inspectDiagnosticEvents(sim));
  } else {
    summary.min_resource_fee = sim.minResourceFee;
    summary.resources = resources(sim.transactionData);
  }
  return { sim, summary };
}

async function waitForTransaction(hash) {
  for (let i = 0; i < 60; i++) {
    const res = await server.getTransaction(hash);
    if (res.status !== rpc.Api.GetTransactionStatus.NOT_FOUND) return res;
    await new Promise((r) => setTimeout(r, 1000));
  }
  throw new Error(`transaction ${hash} not found after 60 s`);
}

/** The core_metrics diagnostic events, when the RPC server returns them. */
function coreMetrics(events) {
  const metrics = {};
  for (const e of events) {
    if (e.topics?.[0] === 'core_metrics' && typeof e.topics[1] === 'string') metrics[e.topics[1]] = String(e.data);
  }
  return Object.keys(metrics).length > 0 ? metrics : null;
}

async function send(tx) {
  const sent = await server.sendTransaction(tx);
  const out = { send_status: sent.status, hash: sent.hash };
  if (sent.status !== 'PENDING') {
    out.error_result = sent.errorResult ? jsonSafe(sent.errorResult.toJson()) : null;
    return out;
  }
  const res = await waitForTransaction(sent.hash);
  out.status = res.status;
  out.ledger = res.ledger;
  out.result_code = res.resultXdr.result.type;
  out.fee_charged = res.resultXdr.feeCharged.toString();
  out.charged_fees = jsonSafe(rpc.inspectChargedFees(res));
  const events = rpc.inspectDiagnosticEvents(res);
  out.core_metrics = coreMetrics(events);
  if (res.status !== rpc.Api.GetTransactionStatus.SUCCESS) {
    out.result = jsonSafe(res.resultXdr.toJson());
    out.diagnostic_events = jsonSafe(events.filter((e) => e.topics?.[0] !== 'core_metrics'));
  }
  return out;
}

// ---- Transactions ----

function transferTx(source, account, auth) {
  return new TransactionBuilder(new Account(source.accountId(), source.sequenceNumber()), {
    fee: INCLUSION_FEE,
    networkPassphrase: PASSPHRASE,
  })
    .addOperation(
      Operation.invokeContractFunction({
        contract: deployments.native_sac,
        function: 'transfer',
        args: [
          Address.fromString(account).toScVal(),
          Address.fromString(deployments.feepayer).toScVal(),
          nativeToScVal(TRANSFER_STROOPS, { type: 'i128' }),
        ],
        ...(auth ? { auth } : {}),
      }),
    )
    .setTimeout(300)
    .build();
}

/** Simulates in record mode and returns the single auth entry. */
async function recordEntry(source, account, out) {
  const { sim, summary } = await simulate(transferTx(source, account), 'record');
  out.sim_record = summary;
  if (rpc.Api.isSimulationError(sim)) throw new Error(`record simulation failed: ${sim.error}`);
  const entries = sim.result?.auth ?? [];
  if (entries.length !== 1) throw new Error(`expected 1 auth entry, got ${entries.length}`);
  out.credentials_type = entries[0].credentials.type;
  return { entry: entries[0], expiration: sim.latestLedger + AUTH_VALID_LEDGERS };
}

async function sign(scenario, entry, expiration) {
  const extraSigners = SCENARIOS[scenario].ed25519
    ? [new Ed25519Signer(stellarKeypair(ED25519_SIGNER), deployments.contracts.ed25519_verifier.id)]
    : [];
  return signOzEntry(entry, [loadKey(scenario)], {
    networkPassphrase: PASSPHRASE,
    authDigestScheme: 'preimage-v1',
    contextRuleIds: CONTEXT_RULE_IDS,
    expiration,
    verifier: deployments.contracts.ml_dsa_verifier.id,
    extraSigners,
  });
}

/** The AuthPayload `signers` map of a signed entry. */
function payloadSigners(entry) {
  const c = entry.credentials;
  const credentials = c.type === 'sorobanCredentialsAddress' ? c.address : c.addressV2;
  const field = (credentials.signature.map ?? []).find((e) => e.key.type === 'scvSymbol' && e.key.sym.toString() === 'signers');
  return field.val.map ?? [];
}

function sigDataSizes(entry) {
  return payloadSigners(entry).map(({ key, val }) => ({
    verifier: Address.fromScAddress(key.vec[1].address).toString(),
    sig_data_bytes: val.bytes.value.length,
  }));
}

/** The sig_data bytes of the ML-DSA signer in a signed entry. */
function mlDsaSigData(entry) {
  const ml = payloadSigners(entry).find(
    ({ key }) => Address.fromScAddress(key.vec[1].address).toString() === deployments.contracts.ml_dsa_verifier.id,
  );
  return ml.val.bytes.value;
}

/**
 * A copy of a signed entry with bit 0 of byte `index` of the ML-DSA signature
 * flipped inside sig_data. sig_data keeps its length, so it is overwritten in
 * place.
 */
function corruptSignature(signed, index) {
  const copy = xdr.SorobanAuthorizationEntry.fromXdr(signed.toXdr());
  const sigData = mlDsaSigData(copy);
  const { publicKey, signature } = nidoV1.decodeSigData(sigData);
  const changed = Uint8Array.from(signature);
  changed[index] ^= 0x01;
  sigData.set(nidoV1.encodeSigData(publicKey, changed));
  // The encoded copy must carry the changed signature, one byte apart.
  const reread = nidoV1.decodeSigData(mlDsaSigData(xdr.SorobanAuthorizationEntry.fromXdr(copy.toXdr())));
  const diff = reread.signature.reduce((n, b, i) => n + (b !== signature[i] ? 1 : 0), 0);
  if (diff !== 1 || hex(reread.publicKey) !== hex(publicKey)) throw new Error('the signature change did not round-trip');
  return copy;
}

function envelope(tx) {
  return { size_bytes: tx.toEnvelope().toXdr().length, fee: tx.fee };
}

// ---- Runs ----

async function transfer(scenario) {
  const account = deployments.accounts[scenario].id;
  const out = { started_at: new Date().toISOString() };
  const source = await server.getAccount(deployments.feepayer);
  const { entry, expiration } = await recordEntry(source, account, out);

  const signed = await sign(scenario, entry, expiration);
  out.auth = { expiration_ledger: expiration, context_rule_ids: CONTEXT_RULE_IDS, signers: sigDataSizes(signed) };

  const tx = transferTx(source, account, [signed]);
  const { sim, summary } = await simulate(tx, 'enforce');
  out.sim_enforce = summary;
  if (rpc.Api.isSimulationError(sim)) return out;

  const final = rpc.assembleTransaction(tx, sim).build();
  final.sign(stellarKeypair(FEEPAYER));
  out.envelope = envelope(final);
  out.chain = await send(final);
  return out;
}

async function negative() {
  const scenario = 'mldsa65';
  const account = deployments.accounts[scenario].id;
  const out = { started_at: new Date().toISOString() };
  const source = await server.getAccount(deployments.feepayer);
  const { entry, expiration } = await recordEntry(source, account, out);

  const signed = await sign(scenario, entry, expiration);
  const BYTE = 0;
  const bad = corruptSignature(signed, BYTE);
  out.auth = {
    expiration_ledger: expiration,
    context_rule_ids: CONTEXT_RULE_IDS,
    signers: sigDataSizes(bad),
    change: `bit 0 of signature byte ${BYTE} flipped inside sig_data, after signOzEntry signed the entry`,
  };

  // Both entries share the nonce, so the valid simulation gives the footprint
  // and resources for the changed entry.
  const good = await simulate(transferTx(source, account, [signed]), 'enforce');
  out.sim_enforce_valid = good.summary;
  if (rpc.Api.isSimulationError(good.sim)) throw new Error(`valid entry failed to simulate: ${good.sim.error}`);
  const badTx = transferTx(source, account, [bad]);
  out.sim_enforce_changed = (await simulate(badTx, 'enforce')).summary;

  const final = rpc.assembleTransaction(badTx, good.sim).build();
  final.sign(stellarKeypair(FEEPAYER));
  out.envelope = envelope(final);
  out.chain = await send(final);
  return out;
}

// ---- Main ----

const scenario = process.argv[2];
if (scenario !== 'negative' && !Object.hasOwn(SCENARIOS, scenario ?? '')) {
  throw new Error('usage: node e2e/testnet/run.mjs <mldsa44|mldsa65|mldsa87|hybrid|negative>');
}
await assertTestnet();

const accountScenario = scenario === 'negative' ? 'mldsa65' : scenario;
const doc = {
  scenario,
  network_passphrase: PASSPHRASE,
  account: deployments.accounts[accountScenario].id,
  ml_dsa_scheme: SCENARIOS[accountScenario].scheme,
  ed25519_signer: SCENARIOS[accountScenario].ed25519,
  auth_digest_scheme: 'preimage-v1',
  transfer_stroops: TRANSFER_STROOPS.toString(),
  inclusion_fee: INCLUSION_FEE,
  packages: Object.fromEntries(
    [
      ['@stellar-pq-kit/oz', 'packages/oz'],
      ['@stellar-pq-kit/core', 'packages/core'],
      ['@stellar-pq-kit/formats', 'packages/formats'],
      ['smart-account-kit', 'node_modules/smart-account-kit'],
      ['@stellar/stellar-sdk', 'node_modules/@stellar/stellar-sdk'],
      ['@noble/post-quantum', 'node_modules/@noble/post-quantum'],
    ].map(([name, path]) => [name, version(path)]),
  ),
};
doc.run = scenario === 'negative' ? await negative() : await transfer(scenario);
writeJson(join(here, 'results', `${scenario}.json`), doc);

const c = doc.run.chain;
console.log(
  c
    ? `${scenario}: ${c.status ?? c.send_status} ${c.hash} fee ${c.fee_charged ?? '-'}`
    : `${scenario}: no transaction, enforce simulation failed: ${doc.run.sim_enforce?.error}`,
);
const expected = scenario === 'negative' ? 'FAILED' : 'SUCCESS';
if (c?.status !== expected) {
  console.log(`expected ${expected}`);
  process.exit(1);
}
if (scenario === 'negative' && !verifierRejected(c.diagnostic_events, deployments.contracts.ml_dsa_verifier.id)) {
  console.log('expected the error Error(Crypto, InvalidInput) "failed verification" from the ML-DSA verifier');
  process.exit(1);
}
