// Writes fixtures/oz-digest-fixtures.json: the signature payload and the
// preimage-v1 auth digest that smart-account-kit computes for several smart
// account auth entries, with V1 (`address`) and V2 (`address_v2`) address
// credentials, for the Rust test in
// contracts/ml-dsa-verifier/src/test/oz_digest.rs, which recomputes the
// signature payload from the entry as the Soroban host does and the digest
// from OpenZeppelin's AuthDigestPreimage struct.
//
// Usage, from the repository root: npm ci && npm run fixtures:oz-digest

import { readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { Address, Networks, StrKey, xdr } from '@stellar/stellar-sdk';
import { computeEntryAuthDigest } from 'smart-account-kit';

const root = join(dirname(fileURLToPath(import.meta.url)), '..');
const version = (path) => JSON.parse(readFileSync(join(root, path, 'package.json'), 'utf8')).version;
const generator = `smart-account-kit ${version('node_modules/smart-account-kit')}, @stellar/stellar-sdk ${version('node_modules/@stellar/stellar-sdk')}`;

const hex = (bytes) => Buffer.from(bytes).toString('hex');
const contract = (byte) => StrKey.encodeContract(new Uint8Array(32).fill(byte));
const scAddress = (address) => Address.fromString(address).toScAddress();

const CREDENTIALS = {
  address: (c) => xdr.SorobanCredentials.sorobanCredentialsAddress(c),
  address_v2: (c) => xdr.SorobanCredentials.sorobanCredentialsAddressV2(c),
};

/** An auth entry for `account` with `token.transfer(account, recipient, amount)` as the root. */
function transferEntry(credentials, account, nonce, amount) {
  return new xdr.SorobanAuthorizationEntry({
    credentials: CREDENTIALS[credentials](
      new xdr.SorobanAddressCredentials({
        address: scAddress(account),
        nonce,
        signatureExpirationLedger: 0,
        signature: xdr.ScVal.scvVoid(),
      }),
    ),
    rootInvocation: new xdr.SorobanAuthorizedInvocation({
      function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(
        new xdr.InvokeContractArgs({
          contractAddress: scAddress(contract(2)),
          functionName: 'transfer',
          args: [
            xdr.ScVal.scvAddress(scAddress(account)),
            xdr.ScVal.scvAddress(scAddress(contract(3))),
            xdr.ScVal.scvI128(new xdr.Int128Parts({ hi: 0n, lo: amount })),
          ],
        }),
      ),
      subInvocations: [],
    }),
  });
}

const V1 = 'address';
const V2 = 'address_v2';
const cases = [
  { credentials: V1, account: contract(1), nonce: 1n, amount: 1000n, expiration: 1000, contextRuleIds: [0] },
  { credentials: V1, account: contract(1), nonce: 1n, amount: 1000n, expiration: 1000, contextRuleIds: [1, 5, 7] },
  { credentials: V1, account: contract(1), nonce: 2n, amount: 5n, expiration: 4294967295, contextRuleIds: [4294967295] },
  { credentials: V1, account: contract(7), nonce: -3n, amount: 1n, expiration: 1, contextRuleIds: [] },
  { credentials: V1, account: contract(9), nonce: 4n, amount: 42n, expiration: 123456, contextRuleIds: [3, 3, 0, 2] },
  // The first case again with V2 credentials, whose preimage adds the address.
  { credentials: V2, account: contract(1), nonce: 1n, amount: 1000n, expiration: 1000, contextRuleIds: [0] },
  { credentials: V2, account: contract(9), nonce: -5n, amount: 7n, expiration: 4294967295, contextRuleIds: [2, 1] },
].map(({ credentials, account, nonce, amount, expiration, contextRuleIds }) => {
  const entry = transferEntry(credentials, account, nonce, amount);
  const digest = computeEntryAuthDigest(Networks.TESTNET, entry, expiration, contextRuleIds, 'preimage-v1');
  return {
    credentials,
    account,
    context_rule_ids: contextRuleIds,
    expiration,
    entry: entry.toXdr('base64'),
    signature_payload: hex(digest.signaturePayload),
    auth_digest: hex(digest.authDigest),
  };
});

const out = {
  generator,
  script: 'tools/gen-oz-digest-fixtures.mjs',
  network_passphrase: Networks.TESTNET,
  auth_digest_scheme: 'preimage-v1',
  cases,
};
writeFileSync(join(root, 'fixtures/oz-digest-fixtures.json'), JSON.stringify(out, null, 2) + '\n');
console.log(`wrote ${cases.length} cases with ${generator}`);
