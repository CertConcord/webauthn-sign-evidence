import assert from 'node:assert/strict';
import {X509Certificate, createHash, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {checkFixedToken, elements} from './fixed-timestamp-token.mjs';
import {chainInput, revocationInput, tokenChain} from './token-chain.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const vector = JSON.parse(read('timestamp-signer-certificate.json'));
const operation = read('operation-evidence.json');
const base64 = value => Buffer.from(value, 'base64');
const root = base64(vector.rootsDerBase64.root);
const errors = {
  'signer-name': 'signer name', 'repeated-attribute': 'repeated attribute',
  'no-identifier': 'no certificate identifier', 'identifier-form': 'certificate identifier form',
  'other-certificate': 'identifier of another certificate',
  'identifier-name': 'name in the certificate identifier',
};

// A token is held whole or as changes of an earlier one, at offsets of the original bytes.
const tokens = {};
for (const [name, {of, changes, tokenDerBase64}] of Object.entries(vector.tokens)) {
  let bytes = of ? tokens[of] : base64(tokenDerBase64);
  for (const {at, remove, insertHex} of [...changes ?? []].reverse())
    bytes = Buffer.concat([bytes.subarray(0, at), Buffer.from(insertHex, 'hex'),
      bytes.subarray(at + remove)]);
  tokens[name] = bytes;
}
const whole = {...vector, tokens: Object.fromEntries(Object.entries(tokens).map(
  ([name, bytes]) => [name, {tokenDerBase64: bytes.toString('base64')}]))};

test('the vector states synthetic times and a rule for each result', () => {
  assert.deepEqual([vector.issuedByTsa, vector.timesAreSynthetic], [false, true]);
  assert.equal(vector.operationDeadline,
    JSON.parse(read('timestamp-token-chain.json')).classicalDeadline);
  assert.deepEqual(Object.keys(errors), Object.keys(vector.rules));
  const used = new Set(vector.cases.map(({expected}) => expected));
  assert.deepEqual([...used].sort(), ['read', ...Object.keys(errors)].sort());
});

test('the reader takes a token only with the certificate that its signature names', async context => {
  for (const {id, token, expected} of vector.cases)
    await context.test(id, () => {
      const check = () => checkFixedToken(tokens[token], operation, root);
      if (expected === 'read') assert.equal(check().genTime, vector.tokens[token].genTime);
      else assert.throws(check, ({message}) => message.split('\n')[0] === errors[expected]);
    });
});

test('an exchanged certificate makes no token count', async context => {
  for (const {id, validationTime, evidence, revocations, expected} of vector.chains)
    await context.test(id, () => assert.equal(tokenChain({validationTime,
      ...chainInput(whole, evidence, {operation}), deadline: vector.operationDeadline,
      revocations: revocationInput(vector, revocations)}).result, expected));
});

// So the signature refuses none of these tokens, also not one with another certificate.
test('every token has the stated hash and a valid signature under the certificate in it', () => {
  for (const [name, bytes] of Object.entries(tokens)) {
    assert.equal(createHash('sha256').update(bytes).digest('hex'), vector.tokens[name].tokenDerSha256);
    const [, wrapped] = elements(elements(bytes)[0].content);
    const [, , , certificates, signers] = elements(elements(wrapped.content)[0].content);
    const [, , , attributes, , signature] = elements(elements(signers.content)[0].content);
    const signedBytes = Buffer.from(attributes.raw);
    signedBytes[0] = 0x31;
    assert(verify(null, signedBytes, new X509Certificate(certificates.content).publicKey,
      signature.content), name);
  }
});
