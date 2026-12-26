import assert from 'node:assert/strict';
import {X509Certificate, createHash, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {checkFixedToken, checkPurpose, elements} from './fixed-timestamp-token.mjs';
import {readRsaResponse} from './rsa-timestamp-response.mjs';
import {present} from './superseded.mjs';
import {chainInput, tokenChain} from './token-chain.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const vector = JSON.parse(read('timestamp-certificate-purpose.json'));
const operation = read('operation-evidence.json');
const base64 = value => Buffer.from(value, 'base64');
const root = base64(vector.rootsDerBase64.root);
const tokens = Object.fromEntries(Object.entries(vector.tokens).map(
  ([name, {tokenDerBase64}]) => [name, base64(tokenDerBase64)]));
const errors = {'key-purpose': 'certificate purpose', 'key-usage': 'certificate key usage'};
const now = group => present('timestamp-certificate-purpose.json', group, vector[group]);
const refused = (check, rule) =>
  assert.throws(check, ({message}) => message.split('\n')[0] ===
    (rule === 'signer-form' ? 'signer certificate form' : errors[rule]));

test('the vector states synthetic times and a rule for each result', () => {
  assert.deepEqual([vector.issuedByTsa, vector.timesAreSynthetic], [false, true]);
  assert.equal(vector.operationDeadline,
    JSON.parse(read('timestamp-token-chain.json')).classicalDeadline);
  assert.deepEqual(Object.keys(errors), Object.keys(vector.rules));
  for (const list of [vector.forms, vector.cases])
    assert.deepEqual([...new Set(list.map(({expected}) => expected))].sort(),
      ['read', ...Object.keys(errors)].sort());
});

test('a certificate has one critical purpose, timestamping, and may sign', async context => {
  for (const {id, afterPublicKeyHex, expected} of now('forms'))
    await context.test(id, () => {
      const check = () => checkPurpose(Buffer.from(afterPublicKeyHex, 'hex'));
      if (expected === 'read') check();
      else refused(check, expected);
    });
});

test('the reader takes a token only under a certificate for timestamping', async context => {
  for (const {id, token, expected} of now('cases'))
    await context.test(id, () => {
      const check = () => checkFixedToken(tokens[token], operation, root);
      if (expected === 'read') assert.equal(check().genTime, vector.tokens[token].genTime);
      else refused(check, expected);
    });
});

test('a certificate for another purpose starts or renews no chain', async context => {
  for (const {id, validationTime, evidence, expected} of vector.chains)
    await context.test(id, () => assert.equal(tokenChain({validationTime,
      ...chainInput(vector, evidence, {operation}), deadline: vector.operationDeadline}).result,
    expected));
});

// A change of the certificate breaks its signature, so the name of the result shows the rule.
// The root as the signer has a valid chain: it issued itself.
test('an RSA response needs a certificate for timestamping', async context => {
  const stored = JSON.parse(read('rsa-timestamp-response.json'));
  for (const {id, of, changes, expected} of now('rsa'))
    await context.test(id, () => {
      const item = stored.cases.find(other => other.id === of);
      let response = base64(item.responseDerBase64);
      for (const {at, remove, insertHex} of [...changes].reverse())
        response = Buffer.concat([response.subarray(0, at), Buffer.from(insertHex, 'hex'),
          response.subarray(at + remove)]);
      assert.throws(() => readRsaResponse({response, request: base64(item.requestDerBase64),
        covered: base64(stored.coveredBase64[item.covered]),
        root: base64(stored.rootsDerBase64[item.root])}), {message: expected});
    });
});

// Some bytes are not read, and a change of them can leave a response that counts.
test('each error for a damaged RSA response is the name of a rule', () => {
  const stored = JSON.parse(read('rsa-timestamp-response.json'));
  const item = stored.cases.find(({id}) => id === 'stored-response');
  const names = new Set([...Object.keys(stored.rules), ...Object.keys(vector.rsaRules)]);
  const response = base64(item.responseDerBase64);
  const others = {request: base64(item.requestDerBase64), covered: base64(stored.coveredBase64.jws),
    root: base64(stored.rootsDerBase64.root)};
  for (let at = 0; at < response.length; at++) {
    const changed = Buffer.from(response);
    changed[at] ^= 0x80;
    for (const bytes of [changed, response.subarray(0, at)]) {
      try {
        readRsaResponse({...others, response: bytes});
      } catch ({message}) {
        assert(names.has(message), `byte ${at}: ${message}`);
      }
    }
  }
});

// So neither a signature nor the certificate chain refuses any of these tokens.
test('every token has the stated hash and valid signatures up to the root', () => {
  const {publicKey} = new X509Certificate(root);
  for (const [name, bytes] of Object.entries(tokens)) {
    assert.equal(createHash('sha256').update(bytes).digest('hex'), vector.tokens[name].tokenDerSha256);
    const [, wrapped] = elements(elements(bytes)[0].content);
    const [, , , certificates, signers] = elements(elements(wrapped.content)[0].content);
    const [, , , attributes, , signature] = elements(elements(signers.content)[0].content);
    const signedBytes = Buffer.from(attributes.raw);
    signedBytes[0] = 0x31;
    const signer = new X509Certificate(certificates.content);
    assert(signer.verify(publicKey), name);
    assert(verify(null, signedBytes, signer.publicKey, signature.content), name);
  }
});
