import assert from 'node:assert/strict';
import {X509Certificate, createHash, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {checkFixedToken, checkPurpose, elements} from './fixed-timestamp-token.mjs';
import {readRsaResponse} from './rsa-timestamp-response.mjs';
import {present} from './superseded.mjs';
import {chainInput, tokenChain} from './token-chain.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const vector = JSON.parse(read('timestamp-certificate-critical-extension.json'));
const responses = JSON.parse(read('rsa-timestamp-response.json'));
const operation = read('operation-evidence.json');
const base64 = value => Buffer.from(value, 'base64');
const digest = value => createHash('sha256').update(value).digest('hex');
const errors = {'signer-form': 'signer certificate form', 'root-form': 'root certificate form',
  'certificate-chain': 'certificate chain', 'key-purpose': 'certificate purpose'};
const refused = (check, rule) =>
  assert.throws(check, ({message}) => message.split('\n')[0] === errors[rule]);

const stored = responses.cases.find(({id}) => id === 'stored-response');
const response = base64(stored.responseDerBase64), rsaRoot = base64(responses.rootsDerBase64.root);
const readChanged = changed => readRsaResponse({response, root: rsaRoot,
  request: base64(stored.requestDerBase64), covered: base64(responses.coveredBase64[stored.covered]),
  ...changed});

function changed(bytes, changes) {
  for (const {at, remove, insertHex} of [...changes].reverse())
    bytes = Buffer.concat([bytes.subarray(0, at), Buffer.from(insertHex, 'hex'),
      bytes.subarray(at + remove)]);
  return bytes;
}

test('the vector states synthetic times, its inputs and a rule for each result', () => {
  assert.deepEqual([vector.issuedByTsa, vector.timesAreSynthetic], [false, true]);
  assert.deepEqual([vector.rsaRootSha256, vector.rsaResponseSha256], [rsaRoot, response].map(digest));
  const results = [vector.cases, vector.forms, vector.rsaRoots, vector.rsaResponses]
    .flat().map(({expected}) => expected);
  assert.deepEqual(new Set(results), new Set(['read', ...Object.keys(vector.rules)]));
});

test('a token is read only if no unprocessed extension is critical', async context => {
  for (const {id, token, root, expected} of vector.cases)
    await context.test(id, () => {
      const {genTime, tokenDerBase64} = vector.tokens[token];
      const check = () =>
        checkFixedToken(base64(tokenDerBase64), operation, base64(vector.rootsDerBase64[root]));
      if (expected === 'read') assert.equal(check().genTime, genTime);
      else refused(check, expected);
    });
});

test('a token with such an extension starts or renews no chain', async context => {
  for (const {id, validationTime, evidence, expected} of vector.chains)
    await context.test(id, () => assert.equal(tokenChain({validationTime,
      ...chainInput(vector, evidence, {operation}), deadline: vector.operationDeadline}).result,
    expected));
});

test('the rule on the purpose refuses such an extension alone', async context => {
  for (const {id, afterPublicKeyHex, expected} of vector.forms)
    await context.test(id, () => {
      const check = () => checkPurpose(Buffer.from(afterPublicKeyHex, 'hex'));
      if (expected === 'read') check();
      else refused(check, expected);
    });
});

test('an RSA response is read only under a root without such an extension', async context => {
  for (const {id, changes, expected} of vector.rsaRoots)
    await context.test(id, () => {
      const check = () => readChanged({root: changed(rsaRoot, changes)});
      if (expected === 'read') check();
      else assert.throws(check, {message: expected});
    });
});

// A change of the certificate breaks its signature, so the name of the result shows the rule.
test('an RSA response with such an extension fails for its purpose', async context => {
  for (const {id, changes, expected} of vector.rsaResponses)
    await context.test(id, () => assert.throws(
      () => readChanged({response: changed(response, changes)}), {message: expected}));
});

test('every superseded result is in its vector and is a refusal now', () => {
  assert.equal(vector.superseded.length, 4);
  for (const {vector: name, group, id, stated, expected} of vector.superseded) {
    assert.notEqual(expected, stated);
    assert.notEqual(expected, 'read');
    const list = present(name, group, JSON.parse(read(name))[group]);
    assert.equal(list.find(item => item.id === id).expected, expected);
  }
  const absent = [{id: 'another-case', expected: 'read'}];
  assert.throws(() => present('timestamp-certificate-form.json', 'roots', absent));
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
