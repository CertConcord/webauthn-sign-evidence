import assert from 'node:assert/strict';
import {X509Certificate, createHash, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {certificateForm, checkFixedToken, elements} from './fixed-timestamp-token.mjs';
import {readRsaResponse, readRsaTstInfo} from './rsa-timestamp-response.mjs';
import {present} from './superseded.mjs';
import {chainInput, tokenChain} from './token-chain.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const vector = JSON.parse(read('timestamp-token-versions.json'));
const responses = JSON.parse(read('rsa-timestamp-response.json'));
const operation = read('operation-evidence.json');
const base64 = value => Buffer.from(value, 'base64');
const digest = value => createHash('sha256').update(value).digest('hex');
const errors = {'signed-data-version': 'signed data version', 'signer-version': 'signer version',
  'tst-info-version': 'TSTInfo version', 'attribute-order': 'attribute order',
  'attribute-values': 'attribute values', 'repeated-attribute': 'repeated attribute',
  'algorithm-protection': 'algorithm protection', 'key-usage': 'certificate key usage'};
const stored = responses.cases.find(({id}) => id === 'stored-response');
const response = base64(stored.responseDerBase64);
const covered = base64(responses.coveredBase64[stored.covered]);
const root = base64(vector.rootsDerBase64.root);
const {subject} = certificateForm(base64(responses.rootsDerBase64.signer), {rsa: true});

function changed(bytes, changes) {
  for (const {at, remove, insertHex} of [...changes].reverse())
    bytes = Buffer.concat([bytes.subarray(0, at), Buffer.from(insertHex, 'hex'),
      bytes.subarray(at + remove)]);
  return bytes;
}
function gives(expected, check, message) {
  if (expected === 'read') check();
  else assert.throws(check, error => error.message.split('\n')[0] === message);
}
// SignedData and SignerInfo of a token
function open(token) {
  const [, wrapped] = elements(elements(token)[0].content);
  const data = elements(elements(wrapped.content)[0].content);
  return {data, signer: elements(elements(data[4].content)[0].content)};
}

test('the vector states synthetic times, its input and a rule for each result', () => {
  assert.deepEqual([vector.issuedByTsa, vector.timesAreSynthetic], [false, true]);
  assert.equal(vector.rsaResponseSha256, digest(response));
  const results = [vector.cases, vector.changed, vector.rsa, vector.rsaTstInfos].flat();
  assert.deepEqual(new Set(results.map(({expected}) => expected)),
    new Set(['read', ...Object.keys(vector.rules)]));
});

test('a token is read only with TSTInfo version 1 and its attributes and their values in order', async context => {
  for (const {id, token, expected} of vector.cases)
    await context.test(id, () => gives(expected,
      () => checkFixedToken(base64(vector.tokens[token].tokenDerBase64), operation, root),
      errors[expected]));
});

// No signature covers these two versions, so anyone can make these copies.
test('a changed version of SignedData or SignerInfo is refused', async context => {
  const token = base64(vector.tokens['right-versions-and-order'].tokenDerBase64);
  for (const {id, changes, expected} of vector.changed)
    await context.test(id, () => gives(expected,
      () => checkFixedToken(changed(token, changes), operation, root), errors[expected]));
});

test('a token of another form starts or renews no chain', async context => {
  for (const {id, validationTime, evidence, expected} of vector.chains)
    await context.test(id, () => assert.equal(tokenChain({validationTime,
      ...chainInput(vector, evidence, {operation}), deadline: vector.operationDeadline}).result,
    expected));
});

test('a record in the first link does not replace the operation', async context => {
  for (const {id, validationTime, expected, ...evidence} of vector.firstLinks)
    await context.test(id, () => assert.equal(tokenChain({validationTime,
      ...chainInput(vector, {record: 'operation', ...evidence}, {operation}),
      deadline: vector.operationDeadline}).result, expected));
});

test('an RSA response follows the same rules', async context => {
  for (const {id, changes, expected} of vector.rsa)
    await context.test(id, () => gives(expected, () => readRsaResponse({
      response: changed(response, changes), root: base64(responses.rootsDerBase64.root),
      request: base64(stored.requestDerBase64), covered}), expected));
});

// The TSTInfo is under the RSA signature, so it is read here without the response.
test('the TSTInfo of an RSA response has version 1', async context => {
  for (const {id, tstInfoHex, expected} of vector.rsaTstInfos)
    await context.test(id, () => gives(expected,
      () => readRsaTstInfo(Buffer.from(tstInfoHex, 'hex'), covered, subject), expected));
  const [, , {content}] = open(elements(elements(response)[0].content)[1].raw).data;
  assert.equal(elements(elements(content)[1].content)[0].content.toString('hex'),
    vector.rsaTstInfos[0].tstInfoHex);
});

test('every superseded result is in its vector and is a refusal now', () => {
  assert.equal(vector.superseded.length, 16);
  for (const {vector: name, group, id, stated, expected} of vector.superseded) {
    assert.equal(stated, group === 'rsa' ? 'signature' : 'read');
    assert(['attribute-order', 'attribute-values'].includes(expected));
    const list = present(name, group, JSON.parse(read(name))[group]);
    assert.equal(list.find(item => item.id === id).expected, expected);
  }
});

// So no signature refuses any of these tokens.
test('every token has the stated hash and valid signatures up to the root', () => {
  const {publicKey} = new X509Certificate(root);
  for (const {tokenDerSha256, tokenDerBase64} of Object.values(vector.tokens)) {
    const bytes = base64(tokenDerBase64);
    assert.equal(digest(bytes), tokenDerSha256);
    const {data, signer: [, , , attributes, , signature]} = open(bytes);
    const signer = new X509Certificate(data[3].content);
    assert(signer.verify(publicKey));
    const signedBytes = Buffer.from(attributes.raw);
    signedBytes[0] = 0x31;
    assert(verify(null, signedBytes, signer.publicKey, signature.content));
  }
});
