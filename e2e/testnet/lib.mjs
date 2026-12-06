// Shared helpers for the testnet end-to-end run: the network guard, the
// stellar CLI, the ML-DSA test seeds and the JSON files.

import { spawnSync } from 'node:child_process';
import { createHash, randomBytes } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, realpathSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, isAbsolute, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import { generateKey } from '@stellar-pq-kit/core';
import { nidoV1 } from '@stellar-pq-kit/formats';
import { Keypair, StrKey, rpc } from '@stellar/stellar-sdk';

export const here = dirname(fileURLToPath(import.meta.url));
export const root = resolve(here, '../..');

// The testnet entry of `stellar network ls --long` (stellar CLI 30.0.1).
export const RPC_URL = 'https://soroban-testnet.stellar.org/';
export const PASSPHRASE = 'Test SDF Network ; September 2015';

export const FEEPAYER = 'pqkit-e2e-feepayer';
export const ED25519_SIGNER = 'pqkit-e2e-ed25519';

// The account constructor adds one rule, and the first rule gets id 0
// (packages/accounts/src/smart_account/storage.rs:813 at OpenZeppelin 1f88887).
export const CONTEXT_RULE_IDS = [0];

// One new ML-DSA key per scenario; the hybrid account also has the Ed25519 signer.
export const SCENARIOS = {
  mldsa44: { scheme: 'ml-dsa-44', ed25519: false },
  mldsa65: { scheme: 'ml-dsa-65', ed25519: false },
  mldsa87: { scheme: 'ml-dsa-87', ed25519: false },
  hybrid: { scheme: 'ml-dsa-65', ed25519: true },
};

export const server = new rpc.Server(RPC_URL);

export const hex = (bytes) => Buffer.from(bytes).toString('hex');
export const sha256Hex = (bytes) => createHash('sha256').update(bytes).digest('hex');

/** Stops the process unless the RPC server reports the testnet passphrase. */
export async function assertTestnet() {
  const { passphrase } = await server.getNetwork();
  if (passphrase !== PASSPHRASE) {
    throw new Error(`refusing to run: ${RPC_URL} reports the passphrase ${JSON.stringify(passphrase)}`);
  }
}

// Every CLI command that talks to the network gets the guarded RPC server and
// passphrase, so it cannot use another network from the CLI config.
export const NETWORK_ARGS = ['--rpc-url', RPC_URL, '--network-passphrase', PASSPHRASE];

/**
 * Runs a command and returns its output. Throws on a non-zero exit with stderr
 * only, because stdout of `stellar keys secret` holds a secret key.
 */
export function run(command, args, { cwd = root, allowFail = false } = {}) {
  const r = spawnSync(command, args, { cwd, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
  if (r.error) throw r.error;
  const out = { status: r.status, stdout: (r.stdout ?? '').trim(), stderr: (r.stderr ?? '').trim() };
  if (r.status !== 0 && !allowFail) {
    throw new Error(`${command} ${args.join(' ')} failed (${r.status}):\n${out.stderr}`);
  }
  return out;
}

/** Runs the stellar CLI; also returns the hashes of the transactions it signed. */
export function stellar(args, opts) {
  const out = run('stellar', args, opts);
  out.txHashes = [...out.stderr.matchAll(/Signing transaction: ([0-9a-f]{64})/g)].map((m) => m[1]);
  return out;
}

export function identityExists(name) {
  return stellar(['keys', 'ls']).stdout.split(/\r?\n/).map((l) => l.trim()).includes(name);
}

export function stellarAddress(name) {
  return stellar(['keys', 'public-key', name]).stdout;
}

/** The raw Ed25519 public key of a CLI identity, read without its secret key. */
export function stellarPublicKey(name) {
  return StrKey.decodeEd25519PublicKey(stellarAddress(name));
}

/** The keypair of a CLI identity. The secret key is read from the CLI config and stays in memory. */
export function stellarKeypair(name) {
  return Keypair.fromSecret(stellar(['keys', 'secret', name]).stdout);
}

// ---- ML-DSA test seeds, outside the repository ----

function userConfigDir() {
  if (process.platform === 'win32') return process.env.APPDATA || join(homedir(), 'AppData', 'Roaming');
  if (process.platform === 'darwin') return join(homedir(), 'Library', 'Application Support');
  return process.env.XDG_CONFIG_HOME || join(homedir(), '.config');
}

/**
 * The real path of `path`: symbolic links and junctions resolved in the part
 * that exists, and the part that does not exist yet appended.
 */
export function realPath(path) {
  let head = resolve(path);
  const tail = [];
  for (;;) {
    try {
      return join(realpathSync.native(head), ...tail);
    } catch (error) {
      const parent = dirname(head);
      if (error.code !== 'ENOENT' || parent === head) throw error;
      tail.unshift(basename(head));
      head = parent;
    }
  }
}

/** Whether `dir` is `repo` or inside it, comparing real paths. */
export function isInside(repo, dir) {
  const rel = relative(realPath(repo), realPath(dir));
  return !(rel === '..' || rel.startsWith(`..${sep}`) || isAbsolute(rel));
}

/** PQKIT_E2E_KEY_DIR, or a stellar-pq-kit folder in the OS user config directory. */
export function keyDir() {
  const dir = resolve(process.env.PQKIT_E2E_KEY_DIR || join(userConfigDir(), 'stellar-pq-kit'));
  if (isInside(root, dir)) {
    throw new Error(`the ML-DSA seed folder ${dir} is inside the repository`);
  }
  return dir;
}

/**
 * On Windows, removes the inherited access entries of `dir` and gives full
 * control of it, and of the files it holds, to the current user only. On
 * other systems the folder is created with mode 0o700.
 */
export function restrictKeyDir(dir) {
  if (process.platform !== 'win32') return;
  const system32 = join(process.env.SystemRoot || 'C:\\Windows', 'System32');
  const user = run(join(system32, 'whoami.exe'), ['/user', '/fo', 'csv', '/nh']).stdout;
  const sid = /"(S-1-[0-9-]+)"$/.exec(user)?.[1];
  if (sid === undefined) throw new Error('whoami /user did not print a SID');
  // A numerical SID needs a leading * (icacls /?). (OI)(CI): files and
  // folders inside inherit the entry.
  run(join(system32, 'icacls.exe'), [dir, '/inheritance:r', '/grant:r', `*${sid}:(OI)(CI)F`, '/q']);
}

const seedFile = (scenario) => join(keyDir(), `testnet-e2e-${scenario}.json`);

/**
 * Creates the seed file of a scenario if it does not exist yet. The `wx` flag
 * makes the write fail instead of replacing a file that already exists.
 */
export function ensureSeed(scenario) {
  const file = seedFile(scenario);
  if (existsSync(file)) return false;
  const { scheme } = SCENARIOS[scenario];
  mkdirSync(keyDir(), { recursive: true, mode: 0o700 });
  restrictKeyDir(keyDir());
  const seed = randomBytes(32);
  const keyData = hex(nidoV1.keyData(generateKey(scheme, { seed }).publicKey));
  const body = { scheme, seed: hex(seed), key_data: keyData };
  writeFileSync(file, JSON.stringify(body, null, 2) + '\n', { flag: 'wx', mode: 0o600 });
  return true;
}

/** The scenario's ML-DSA key, checked against the key_data stored with its seed. */
export function loadKey(scenario) {
  const stored = JSON.parse(readFileSync(seedFile(scenario), 'utf8'));
  const { scheme } = SCENARIOS[scenario];
  if (stored.scheme !== scheme) throw new Error(`${scenario}: seed file is for ${stored.scheme}, not ${scheme}`);
  const key = generateKey(scheme, { seed: Buffer.from(stored.seed, 'hex') });
  if (hex(nidoV1.keyData(key.publicKey)) !== stored.key_data) {
    throw new Error(`${scenario}: seed file does not match its key_data`);
  }
  return key;
}

// ---- Result checks ----

/**
 * Whether the diagnostic events, as run.mjs stores them, hold the host error
 * `Error(Crypto, InvalidInput)` with the message "failed verification" in the
 * contract `verifier`.
 */
export function verifierRejected(events, verifier) {
  return (events ?? []).some(
    (e) =>
      e.contractId === verifier &&
      e.topics?.[0] === 'error' &&
      e.topics[1]?.type === 'system' &&
      e.topics[1].errorType === 'sceCrypto' &&
      e.topics[1].value === 'scecInvalidInput' &&
      Array.isArray(e.data) &&
      e.data[0] === 'failed verification',
  );
}

// ---- JSON files ----

export function readJson(file, fallback) {
  return existsSync(file) ? JSON.parse(readFileSync(file, 'utf8')) : fallback;
}

export function writeJson(file, value) {
  mkdirSync(dirname(file), { recursive: true });
  writeFileSync(file, JSON.stringify(value, null, 2) + '\n');
}

/** A path relative to the repository root with forward slashes, so no local path is stored. */
export const repoPath = (path) => relative(root, path).split('\\').join('/');
