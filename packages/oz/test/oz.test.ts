import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';

import { SCHEMES, generateKey, verify, type Scheme, type SigningKey } from '@stellar-pq-kit/core';
import { nidoV1 } from '@stellar-pq-kit/formats';
import { signOzEntry } from '@stellar-pq-kit/oz';
import { Address, Keypair, Networks, StrKey, xdr } from '@stellar/stellar-sdk';
import { Ed25519Signer, computeEntryAuthDigest, createExternalSigner, type AuthDigestSigner } from 'smart-account-kit';

const NETWORK = Networks.TESTNET;
const contract = (byte: number) => StrKey.encodeContract(new Uint8Array(32).fill(byte));
const ACCOUNT = contract(1);
const TOKEN = contract(2);
const RECIPIENT = contract(3);
const ML_DSA_VERIFIER = contract(4);
const ED25519_VERIFIER = contract(5);
const EXPIRATION = 1000;

const toHex = (b: Uint8Array) => Buffer.from(b).toString('hex');
const key = (scheme: Scheme, seed = 1) => generateKey(scheme, { seed: new Uint8Array(32).fill(seed) });
const scAddress = (address: string) => Address.fromString(address).toScAddress();

/** An auth entry for `ACCOUNT`, with `TOKEN.transfer(ACCOUNT, RECIPIENT, 1000)` as the root. */
function transferEntry(opts: { expiration?: number; v2?: boolean; root?: xdr.InvokeContractArgs } = {}) {
  const credentials = new xdr.SorobanAddressCredentials({
    address: scAddress(ACCOUNT),
    nonce: 42n,
    signatureExpirationLedger: opts.expiration ?? 0,
    signature: xdr.ScVal.scvVoid(),
  });
  const root =
    opts.root ??
    new xdr.InvokeContractArgs({
      contractAddress: scAddress(TOKEN),
      functionName: 'transfer',
      args: [
        xdr.ScVal.scvAddress(scAddress(ACCOUNT)),
        xdr.ScVal.scvAddress(scAddress(RECIPIENT)),
        xdr.ScVal.scvI128(new xdr.Int128Parts({ hi: 0n, lo: 1000n })),
      ],
    });
  return new xdr.SorobanAuthorizationEntry({
    credentials: opts.v2
      ? xdr.SorobanCredentials.sorobanCredentialsAddressV2(credentials)
      : xdr.SorobanCredentials.sorobanCredentialsAddress(credentials),
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(root),
      subInvocations: [],
    }),
  });
}

function expectedDigest(entry: xdr.SorobanAuthorizationEntry, contextRuleIds: number[], expiration = EXPIRATION) {
  return computeEntryAuthDigest(NETWORK, entry, expiration, contextRuleIds, 'preimage-v1').authDigest;
}

interface PayloadSigner {
  verifier: string;
  keyData: Uint8Array;
  signature: Uint8Array;
}

/** Reads the AuthPayload `{ context_rule_ids, signers }` from a signed entry. */
function payloadOf(entry: xdr.SorobanAuthorizationEntry) {
  const c = entry.credentials;
  const credentials =
    c.type === 'sorobanCredentialsAddress' ? c.address : c.type === 'sorobanCredentialsAddressV2' ? c.addressV2 : undefined;
  assert.ok(credentials, `unexpected credentials ${c.type}`);
  const signature = credentials.signature;
  assert.equal(signature.type, 'scvMap');
  const fields = new Map((signature.map ?? []).map((e) => [e.key.type === 'scvSymbol' ? e.key.sym.toString() : '', e.val]));
  const ids = fields.get('context_rule_ids');
  const signers = fields.get('signers');
  assert.ok(ids?.type === 'scvVec' && signers?.type === 'scvMap');
  const contextRuleIds = (ids.vec ?? []).map((v) => (v.type === 'scvU32' ? v.u32 : NaN));
  const list: PayloadSigner[] = (signers.map ?? []).map(({ key: k, val }) => {
    assert.ok(k.type === 'scvVec' && val.type === 'scvBytes');
    const [tag, verifier, keyData] = k.vec ?? [];
    assert.ok(tag?.type === 'scvSymbol' && tag.sym.toString() === 'External');
    assert.ok(verifier?.type === 'scvAddress' && keyData?.type === 'scvBytes');
    return {
      verifier: Address.fromScAddress(verifier.address).toString(),
      keyData: keyData.bytes.value,
      signature: val.bytes.value,
    };
  });
  return { expiration: credentials.signatureExpirationLedger, contextRuleIds, signers: list };
}

/** Asserts that every ML-DSA signer in the payload signed `digest`, and returns their schemes. */
function verifyMlDsa(signers: PayloadSigner[], digest: Uint8Array): Scheme[] {
  return signers
    .filter((s) => s.verifier === ML_DSA_VERIFIER)
    .map((s) => {
      const { scheme, publicKey, signature } = nidoV1.decodeSigData(s.signature);
      assert.equal(toHex(s.keyData), createHash('sha256').update(publicKey).digest('hex'));
      assert.equal(verify(scheme, publicKey, digest, signature, nidoV1.context), true, scheme);
      return scheme;
    });
}

/** Wraps a key so a test can count calls to `sign`. */
function counted(inner: SigningKey) {
  const counter = { calls: 0 };
  const wrapped: SigningKey = {
    scheme: inner.scheme,
    publicKey: inner.publicKey,
    sign: (message, context, opts) => {
      counter.calls += 1;
      return inner.sign(message, context, opts);
    },
  };
  return { key: wrapped, counter };
}

const options = (contextRuleIds = [0]) => ({
  networkPassphrase: NETWORK,
  authDigestScheme: 'preimage-v1' as const,
  contextRuleIds,
  expiration: EXPIRATION,
  verifier: ML_DSA_VERIFIER,
});

test('the package exports signOzEntry and nothing else', async () => {
  assert.deepEqual(Object.keys(await import('@stellar-pq-kit/oz')), ['signOzEntry']);
});

test('keys of all three schemes sign, and each signature verifies over the expected digest', async () => {
  const entry = transferEntry();
  const signed = await signOzEntry(entry, SCHEMES.map((s) => key(s)), options());
  const payload = payloadOf(signed);
  assert.equal(payload.expiration, EXPIRATION);
  assert.deepEqual(payload.contextRuleIds, [0]);
  assert.equal(payload.signers.length, 3);
  assert.deepEqual(verifyMlDsa(payload.signers, expectedDigest(entry, [0])).sort(), [...SCHEMES]);
  // The input entry is not changed.
  assert.equal(entry.credentials.type === 'sorobanCredentialsAddress' && entry.credentials.address.signature.type, 'scvVoid');
});

test('one and several context rule ids are bound into the digest', async () => {
  const entry = transferEntry();
  const digests = [];
  for (const ids of [[0], [1, 5, 7]]) {
    const payload = payloadOf(await signOzEntry(entry, [key('ml-dsa-44')], options(ids)));
    assert.deepEqual(payload.contextRuleIds, ids);
    const digest = expectedDigest(entry, ids);
    assert.deepEqual(verifyMlDsa(payload.signers, digest), ['ml-dsa-44']);
    digests.push(toHex(digest));
  }
  assert.notEqual(digests[0], digests[1]);
});

test('a base64 entry returns a base64 entry, and V2 credentials sign too', async () => {
  const entry = transferEntry({ v2: true });
  const signed = await signOzEntry(entry.toXdr('base64'), [key('ml-dsa-65')], options());
  assert.equal(typeof signed, 'string');
  const decoded = xdr.SorobanAuthorizationEntry.fromXdr(signed, 'base64');
  assert.equal(decoded.credentials.type, 'sorobanCredentialsAddressV2');
  assert.deepEqual(verifyMlDsa(payloadOf(decoded).signers, expectedDigest(entry, [0])), ['ml-dsa-65']);
});

test('hybrid: ML-DSA keys and an Ed25519Signer end up in the same payload', async () => {
  const entry = transferEntry();
  const keypair = Keypair.fromRawEd25519Seed(Buffer.alloc(32, 9));
  const ed25519 = new Ed25519Signer(keypair, ED25519_VERIFIER);
  const signed = await signOzEntry(entry, [key('ml-dsa-44'), key('ml-dsa-87')], {
    ...options(),
    extraSigners: [ed25519],
  });
  const { signers } = payloadOf(signed);
  const digest = expectedDigest(entry, [0]);
  assert.equal(signers.length, 3);
  assert.deepEqual(verifyMlDsa(signers, digest).sort(), ['ml-dsa-44', 'ml-dsa-87']);
  const ed = signers.filter((s) => s.verifier === ED25519_VERIFIER);
  assert.equal(ed.length, 1);
  assert.equal(toHex(ed[0]!.keyData), toHex(keypair.rawPublicKey()));
  assert.equal(keypair.verify(digest, ed[0]!.signature), true);
});

test('the expiration in the entry is used when none is passed', async () => {
  const entry = transferEntry({ expiration: 777 });
  const { expiration: _omit, ...rest } = options();
  const payload = payloadOf(await signOzEntry(entry, [key('ml-dsa-44')], rest));
  assert.equal(payload.expiration, 777);
  verifyMlDsa(payload.signers, expectedDigest(entry, [0], 777));
});

test('approve sees the entry, and signing stops unless it returns true', async () => {
  const entry = transferEntry();
  for (const answer of [false, undefined, 'yes', 1]) {
    const { key: k, counter } = counted(key('ml-dsa-44'));
    let seen: unknown;
    await assert.rejects(
      signOzEntry(entry, [k], {
        ...options(),
        approve: (e) => {
          seen = e;
          return answer as boolean;
        },
      }),
      { message: 'approve did not return true; nothing was signed' },
    );
    assert.equal(seen, entry);
    assert.equal(counter.calls, 0);
  }
  const payload = payloadOf(await signOzEntry(entry, [key('ml-dsa-44')], { ...options(), approve: async () => true }));
  assert.equal(payload.signers.length, 1);
});

test('legacy-concat is refused', async () => {
  const { key: k, counter } = counted(key('ml-dsa-44'));
  const legacy = { ...options(), authDigestScheme: 'legacy-concat' as unknown as 'preimage-v1' };
  await assert.rejects(signOzEntry(transferEntry(), [k], legacy), {
    message: 'authDigestScheme must be preimage-v1, got legacy-concat',
  });
  assert.equal(counter.calls, 0);
});

test('a missing, zero, non-integer or conflicting expiration is refused', async () => {
  const { expiration: _omit, ...noExpiration } = options();
  const range = (v: number) => ({ name: 'RangeError', message: `expiration must be an integer from 1 to 4294967295, got ${v}` });
  const cases: [xdr.SorobanAuthorizationEntry, object, object][] = [
    [transferEntry(), noExpiration, { message: 'no expiration: pass one, or sign an entry with a non-zero signatureExpirationLedger' }],
    [transferEntry(), { ...noExpiration, expiration: 0 }, range(0)],
    [transferEntry({ expiration: 500 }), { ...noExpiration, expiration: 0 }, range(0)],
    [transferEntry(), { ...noExpiration, expiration: 100.5 }, range(100.5)],
    [transferEntry(), { ...noExpiration, expiration: 2 ** 32 }, range(2 ** 32)],
    [transferEntry(), { ...noExpiration, expiration: NaN }, range(NaN)],
    [
      transferEntry({ expiration: 500 }),
      { ...noExpiration, expiration: 600 },
      { message: "expiration 600 differs from the entry's signatureExpirationLedger 500" },
    ],
  ];
  for (const [entry, opts, error] of cases) {
    const { key: k, counter } = counted(key('ml-dsa-44'));
    await assert.rejects(signOzEntry(entry, [k], opts as ReturnType<typeof options>), error);
    assert.equal(counter.calls, 0);
  }
});

test('two keys with the same key_data are refused', async () => {
  const { key: k, counter } = counted(key('ml-dsa-44'));
  const keyData = toHex(nidoV1.keyData(k.publicKey));
  await assert.rejects(signOzEntry(transferEntry(), [k, key('ml-dsa-65'), key('ml-dsa-44')], options()), {
    message: `two keys have the key_data ${keyData}`,
  });
  assert.equal(counter.calls, 0);
});

test('an extra signer with the identity of an ML-DSA signer is refused', async () => {
  const { key: k, counter } = counted(key('ml-dsa-44'));
  const keyData = nidoV1.keyData(k.publicKey);
  let extraCalls = 0;
  const impostor: AuthDigestSigner = {
    signer: createExternalSigner(ML_DSA_VERIFIER, keyData),
    signAuthDigest: () => {
      extraCalls += 1;
      return Buffer.alloc(64);
    },
  };
  await assert.rejects(signOzEntry(transferEntry(), [k], { ...options(), extraSigners: [impostor] }), {
    message: `an extra signer has the identity of the ML-DSA signer with key_data ${toHex(keyData)}`,
  });
  assert.equal(counter.calls, 0);
  assert.equal(extraCalls, 0);

  // The same key_data under another verifier is another identity.
  const other: AuthDigestSigner = { ...impostor, signer: createExternalSigner(ED25519_VERIFIER, keyData) };
  const { signers } = payloadOf(await signOzEntry(transferEntry(), [key('ml-dsa-44')], { ...options(), extraSigners: [other] }));
  assert.equal(signers.length, 2);
});

test('a smart-account mutation is refused by smart-account-kit, and the error reaches the caller', async () => {
  const mutation = new xdr.InvokeContractArgs({
    contractAddress: scAddress(ACCOUNT),
    functionName: 'remove_signer',
    args: [xdr.ScVal.scvU32(0), xdr.ScVal.scvU32(1)],
  });
  const { key: k, counter } = counted(key('ml-dsa-44'));
  await assert.rejects(signOzEntry(transferEntry({ root: mutation }), [k], options()), {
    name: 'ValidationError',
    message: 'Refusing a smart-account mutation on a generic signing path. Use the dedicated admin signing method.',
  });
  assert.equal(counter.calls, 0);
});

test('a bound signer refuses a digest other than the expected one', async () => {
  // A key whose publicKey getter changes the context rule ids after the
  // expected digest was computed, so smart-account-kit asks for another digest.
  const inner = key('ml-dsa-44');
  const contextRuleIds = [0];
  let calls = 0;
  const sneaky: SigningKey = {
    scheme: inner.scheme,
    get publicKey() {
      contextRuleIds.push(9);
      return inner.publicKey;
    },
    sign: (message, context, opts) => {
      calls += 1;
      return inner.sign(message, context, opts);
    },
  };
  await assert.rejects(signOzEntry(transferEntry(), [sneaky], options(contextRuleIds)), {
    message: 'refusing to sign a digest other than the one computed for this entry',
  });
  assert.deepEqual(contextRuleIds, [0, 9]);
  assert.equal(calls, 0);
});
