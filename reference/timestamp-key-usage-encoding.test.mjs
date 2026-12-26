import assert from 'node:assert/strict';
import {X509Certificate, createHash, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {certificateForm, checkFixedToken, checkPurpose, elements} from './fixed-timestamp-token.mjs';
import {readRsaResponse} from './rsa-timestamp-response.mjs';
import {present} from './superseded.mjs';
import {chainInput, revocationInput, tokenChain} from './token-chain.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const vector = JSON.parse(read('timestamp-key-usage-encoding.json'));
const responses = JSON.parse(read('rsa-timestamp-response.json'));
const operation = read('operation-evidence.json');
const base64 = value => Buffer.from(value, 'base64');
const digest = value => createHash('sha256').update(value).digest('hex');
const errors = {'key-usage': 'certificate key usage', 'signer-form': 'signer certificate form',
  'root-form': 'root certificate form'};
const stored = responses.cases.find(({id}) => id === 'stored-response');
const response = base64(stored.responseDerBase64), rsaRoot = base64(responses.rootsDerBase64.root);
const root = base64(vector.rootsDerBase64.root);
const tokenOf = name => base64(vector.tokens[name].tokenDerBase64);

function changed(bytes, changes) {
  for (const {at, remove, insertHex} of [...changes].reverse())
    bytes = Buffer.concat([bytes.subarray(0, at), Buffer.from(insertHex, 'hex'),
      bytes.subarray(at + remove)]);
  return bytes;
}
function gives(expected, check, message = errors[expected]) {
  if (expected === 'read') check();
  else assert.throws(check, error => error.message.split('\n')[0] === message);
}

test('the vector states synthetic times, its input and a rule for each result', () => {
  assert.deepEqual([vector.issuedByTsa, vector.timesAreSynthetic], [false, true]);
  assert.equal(vector.rsaResponseSha256, digest(response));
  const results = [vector.forms, vector.cases, vector.roots, vector.rsaRoots, vector.rsa].flat();
  assert.deepEqual(new Set(results.map(({expected}) => expected)),
    new Set(['read', ...Object.keys(vector.rules)]));
});

test('the last bit of the key usage of a signer is 1', async context => {
  for (const {id, afterPublicKeyHex, expected} of vector.forms)
    await context.test(id, () => gives(expected,
      () => checkPurpose(Buffer.from(afterPublicKeyHex, 'hex'))));
});

test('a token is read only if the key usage of its signer has this encoding', async context => {
  for (const {id, token, expected} of vector.cases)
    await context.test(id, () => gives(expected,
      () => checkFixedToken(tokenOf(token), operation, root)));
});

test('a token is read only if the key usage of its root has this encoding', async context => {
  for (const {id, changes, expected} of vector.roots)
    await context.test(id, () => gives(expected,
      () => checkFixedToken(tokenOf('digital-signature'), operation, changed(root, changes))));
});

// The caller gives the revoked certificate, and no rule for a certificate in a token applies to it.
test('a revoked certificate with another encoding still limits the tokens under its key', async context => {
  for (const {id, validationTime, evidence, revocations, expected} of vector.chains)
    await context.test(id, () => assert.equal(tokenChain({validationTime,
      ...chainInput(vector, evidence, {operation}), deadline: vector.operationDeadline,
      revocations: revocationInput(vector, revocations)}).result, expected));
});

const readRsa = (bytes, anchor) => readRsaResponse({response: bytes, root: anchor,
  request: base64(stored.requestDerBase64), covered: base64(responses.coveredBase64[stored.covered])});
test('an RSA response is read only if the key usage of its root has this encoding', async context => {
  for (const {id, changes, expected} of vector.rsaRoots)
    await context.test(id, () => {
      const anchor = changed(rsaRoot, changes);
      gives(expected, () => readRsa(response, anchor), expected);
      // The key and the name of the root do not change, so the form alone refuses it.
      if (expected === 'read') assert(certificateForm(anchor, {rsa: true}).signsCertificates);
      else assert.throws(() => certificateForm(anchor, {rsa: true}));
    });
});

// A change of the certificate breaks its signature, so the name of the result shows the rule.
test('the key usage of an RSA signer has this encoding', async context => {
  for (const {id, changes, expected} of vector.rsa)
    await context.test(id, () => gives(expected,
      () => readRsa(changed(response, changes), rsaRoot), expected));
});

test('every superseded result is in its vector and is a refusal now', () => {
  assert.equal(vector.superseded.length, 4);
  for (const {vector: name, group, id, stated, expected} of vector.superseded) {
    assert.equal(stated, 'read');
    const list = present(name, group, JSON.parse(read(name))[group]);
    assert.equal(list.find(item => item.id === id).expected, expected);
  }
});

// So no signature refuses any of these tokens.
test('every token has the stated hash and valid signatures up to the root', () => {
  const {publicKey} = new X509Certificate(root);
  for (const [name, {tokenDerSha256}] of Object.entries(vector.tokens)) {
    const bytes = tokenOf(name);
    assert.equal(digest(bytes), tokenDerSha256);
    const [, wrapped] = elements(elements(bytes)[0].content);
    const [, , , certificates, signers] = elements(elements(wrapped.content)[0].content);
    assert(certificates.content.equals(base64(vector.certificatesDerBase64[name])));
    const signer = new X509Certificate(certificates.content);
    assert(signer.verify(publicKey));
    const [, , , attributes, , signature] = elements(elements(signers.content)[0].content);
    const signedBytes = Buffer.from(attributes.raw);
    signedBytes[0] = 0x31;
    assert(verify(null, signedBytes, signer.publicKey, signature.content));
  }
});
