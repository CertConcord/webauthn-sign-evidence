import assert from 'node:assert/strict';
import {X509Certificate, createHash, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {checkFixedToken, checkPurpose, elements} from './fixed-timestamp-token.mjs';
import {readRsaResponse} from './rsa-timestamp-response.mjs';
import {present} from './superseded.mjs';
import {chainInput, tokenChain} from './token-chain.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const vector = JSON.parse(read('timestamp-certificate-key-usage.json'));
const responses = JSON.parse(read('rsa-timestamp-response.json'));
const operation = read('operation-evidence.json');
const base64 = value => Buffer.from(value, 'base64');
const digest = value => createHash('sha256').update(value).digest('hex');
const refusal = {message: 'certificate key usage'};
const stored = responses.cases.find(({id}) => id === 'stored-response');
const response = base64(stored.responseDerBase64);

function changed(bytes, changes) {
  for (const {at, remove, insertHex} of [...changes].reverse())
    bytes = Buffer.concat([bytes.subarray(0, at), Buffer.from(insertHex, 'hex'),
      bytes.subarray(at + remove)]);
  return bytes;
}

test('the vector states synthetic times, its input and a rule for each result', () => {
  assert.deepEqual([vector.issuedByTsa, vector.timesAreSynthetic], [false, true]);
  assert.equal(vector.rsaResponseSha256, digest(response));
  const results = [vector.forms, vector.cases, vector.rsa].flat().map(({expected}) => expected);
  assert.deepEqual(new Set(results), new Set(['read', ...Object.keys(vector.rules)]));
});

test('the key usage of an ML-DSA-87 signer gives the recorded result', async context => {
  for (const {id, afterPublicKeyHex, expected} of
      present('timestamp-certificate-key-usage.json', 'forms', vector.forms))
    await context.test(id, () => {
      const fields = Buffer.from(afterPublicKeyHex, 'hex');
      if (expected === 'read') checkPurpose(fields);
      else assert.throws(() => checkPurpose(fields), refusal);
    });
});

test('a token is read only if its signer has such a key usage, whatever the root has', async context => {
  for (const {id, token, root, expected} of vector.cases)
    await context.test(id, () => {
      const {genTime, tokenDerBase64} = vector.tokens[token];
      const check = () =>
        checkFixedToken(base64(tokenDerBase64), operation, base64(vector.rootsDerBase64[root]));
      if (expected === 'read') assert.equal(check().genTime, genTime);
      else assert.throws(check, refusal);
    });
});

test('a token of another signer starts or renews no chain', async context => {
  for (const {id, validationTime, evidence, expected} of vector.chains)
    await context.test(id, () => assert.equal(tokenChain({validationTime,
      ...chainInput(vector, evidence, {operation}), deadline: vector.operationDeadline}).result,
    expected));
});

// A change of the certificate breaks its signature, so the name of the result shows the rule.
test('an RSA signer may have the five bits, but not certificate signing without the CA flag', async context => {
  for (const {id, changes, expected} of vector.rsa)
    await context.test(id, () => assert.throws(() => readRsaResponse({
      response: changed(response, changes), root: base64(responses.rootsDerBase64.root),
      request: base64(stored.requestDerBase64), covered: base64(responses.coveredBase64[stored.covered]),
    }), {message: expected}));
});

test('both superseded results are in their vector and are refusals now', () => {
  assert.equal(vector.superseded.length, 2);
  for (const {vector: name, group, id, stated, expected} of vector.superseded) {
    assert.deepEqual([stated, expected], ['read', 'key-usage']);
    const list = present(name, group, JSON.parse(read(name))[group]);
    assert.equal(list.find(item => item.id === id).expected, expected);
  }
});

// So no signature refuses any of these tokens.
test('every token has the stated hash and valid signatures up to the root', () => {
  const {publicKey} = new X509Certificate(base64(vector.rootsDerBase64.root));
  for (const {tokenDerSha256, tokenDerBase64} of Object.values(vector.tokens)) {
    const bytes = base64(tokenDerBase64);
    assert.equal(digest(bytes), tokenDerSha256);
    const [, wrapped] = elements(elements(bytes)[0].content);
    const [, , , certificates, signers] = elements(elements(wrapped.content)[0].content);
    const signer = new X509Certificate(certificates.content);
    assert(signer.verify(publicKey));
    const [, , , attributes, , signature] = elements(elements(signers.content)[0].content);
    const signedBytes = Buffer.from(attributes.raw);
    signedBytes[0] = 0x31;
    assert(verify(null, signedBytes, signer.publicKey, signature.content));
  }
});
