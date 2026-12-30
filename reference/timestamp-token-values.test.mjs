import assert from 'node:assert/strict';
import {X509Certificate, createHash, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {certificateForm, checkFixedToken, elements} from './fixed-timestamp-token.mjs';
import {readRsaResponse, readRsaTstInfo} from './rsa-timestamp-response.mjs';
import {chainInput, tokenChain} from './token-chain.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const vector = JSON.parse(read('timestamp-token-values.json'));
const responses = JSON.parse(read('rsa-timestamp-response.json'));
const operation = read('operation-evidence.json');
const base64 = value => Buffer.from(value, 'base64');
const digest = value => createHash('sha256').update(value).digest('hex');
const errors = {'token-form': 'DER structure', 'tst-info-version': 'TSTInfo version',
  'attribute-order': 'attribute order', signature: 'CMS signature'};
const stored = responses.cases.find(({id}) => id === 'stored-response');
const response = base64(stored.responseDerBase64);
const covered = base64(responses.coveredBase64[stored.covered]);
const root = base64(vector.rootsDerBase64.root);
const certificate = base64(responses.rootsDerBase64.signer);
const {subject} = certificateForm(certificate, {rsa: true});

function changed(bytes, changes) {
  for (const {at, remove, insertHex} of [...changes].reverse())
    bytes = Buffer.concat([bytes.subarray(0, at), Buffer.from(insertHex, 'hex'),
      bytes.subarray(at + remove)]);
  return bytes;
}
function gives(expected, check, message) {
  if (['read', 'counts'].includes(expected)) check();
  else assert.throws(check, error => error.message.split('\n')[0] === message);
}
// SignedData of a token
function open(token) {
  const [, wrapped] = elements(elements(token)[0].content);
  return elements(elements(wrapped.content)[0].content);
}

test('the vector states synthetic times, its input and a rule for each result', () => {
  assert.deepEqual([vector.issuedByTsa, vector.timesAreSynthetic], [false, true]);
  assert.equal(vector.rsaResponseSha256, digest(response));
  const results = [vector.cases, vector.changed, vector.chains, vector.rsaTstInfos, vector.rsa,
    vector.rsaCertificates].flat();
  assert.deepEqual(new Set(results.map(({expected}) => expected)),
    new Set(['read', 'counts', ...Object.keys(vector.rules)]));
});

test('a token is read only with a policy, a serial number and a nonce in DER', async context => {
  for (const {id, token, changes = [], expected} of [...vector.cases, ...vector.changed])
    await context.test(id, () => gives(expected,
      () => checkFixedToken(changed(base64(vector.tokens[token].tokenDerBase64), changes), operation, root),
      errors[expected]));
});

test('a token with another encoding starts or renews no chain', async context => {
  for (const {id, validationTime, evidence, expected} of vector.chains)
    await context.test(id, () => assert.equal(tokenChain({validationTime,
      ...chainInput(vector, evidence, {operation}), deadline: vector.operationDeadline}).result,
    expected));
});

// The TSTInfo is under the RSA signature, so it is read here without the response.
test('the TSTInfo of an RSA response has its fields in DER and names the signer', async context => {
  for (const {id, tstInfoHex, expected} of vector.rsaTstInfos)
    await context.test(id, () => gives(expected,
      () => readRsaTstInfo(Buffer.from(tstInfoHex, 'hex'), covered, subject), expected));
  const [, , {content}, {content: held}] = open(elements(elements(response)[0].content)[1].raw);
  assert.equal(elements(elements(content)[1].content)[0].content.toString('hex'),
    vector.rsaTstInfos[0].tstInfoHex);
  assert(held.equals(certificate));
});

// Changes that the response cannot show, as its signature is over the unchanged TSTInfo.
test('the TSTInfo of an RSA response has an accuracy of one second and no extensions', () => {
  const hex = vector.rsaTstInfos[0].tstInfoHex, bytes = Buffer.from(hex, 'hex');
  const read = tstInfo => readRsaTstInfo(tstInfo, covered, subject);
  assert.doesNotThrow(() => read(bytes));
  assert.equal(hex.split('3003020101').length, 2);
  // The sequence with other content, and with its length written again.
  const [outer] = elements(bytes);
  const sequence = hexContent => {
    const content = Buffer.from(hexContent, 'hex'), size = content.length;
    const length = size < 0x80 ? [size] : size < 0x100 ? [0x81, size] : [0x82, size >> 8, size & 0xff];
    return Buffer.concat([Buffer.from([0x30, ...length]), content]);
  };
  const content = outer.content.toString('hex');
  assert.deepEqual(sequence(content), bytes);
  const refused = (hexContent, what) =>
    assert.throws(() => read(sequence(hexContent)), {message: 'token-form'}, what);
  // Two seconds, zero seconds, one millisecond without seconds, and one second with one millisecond.
  for (const accuracy of ['3003020102', '3003020100', '3003800101', '3006020101800101'])
    refused(content.replace('3003020101', accuracy), accuracy);
  // An extensions field [1] after the last member, empty and with one extension.
  for (const extensions of ['a100', 'a10b300906032a030404020500']) refused(content + extensions, extensions);
});

test('a changed TSTInfo in an RSA response fails the message digest', async context => {
  for (const {id, changes, expected} of vector.rsa)
    await context.test(id, () => gives(expected, () => readRsaResponse({
      response: changed(response, changes), root: base64(responses.rootsDerBase64.root),
      request: base64(stored.requestDerBase64), covered}), expected));
});

// So the subject is the only subject name of a certificate that this reader accepts.
test('the form of an RSA certificate allows no subjectAltName', async context => {
  for (const {id, changes, expected} of vector.rsaCertificates)
    await context.test(id, () => {
      const form = () => certificateForm(changed(certificate, changes), {rsa: true});
      if (expected === 'read') form();
      else assert.throws(form);
    });
});

// So no signature refuses any of these tokens.
test('every token has the stated hash and valid signatures up to the root', () => {
  const {publicKey} = new X509Certificate(root);
  for (const {tokenDerSha256, tokenDerBase64} of Object.values(vector.tokens)) {
    const bytes = base64(tokenDerBase64);
    assert.equal(digest(bytes), tokenDerSha256);
    const [, , , certificates, signers] = open(bytes);
    const [, , , attributes, , signature] = elements(elements(signers.content)[0].content);
    const signer = new X509Certificate(certificates.content);
    assert(signer.verify(publicKey));
    const signedBytes = Buffer.from(attributes.raw);
    signedBytes[0] = 0x31;
    assert(verify(null, signedBytes, signer.publicKey, signature.content));
  }
});
