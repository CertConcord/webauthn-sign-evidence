import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {checkFixedToken} from './fixed-timestamp-token.mjs';
import {readRsaResponse} from './rsa-timestamp-response.mjs';
import {present} from './superseded.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const vector = JSON.parse(read('timestamp-signed-attributes.json'));
const responses = JSON.parse(read('rsa-timestamp-response.json'));
const operation = read('operation-evidence.json');
const base64 = value => Buffer.from(value, 'base64');
const digest = value => createHash('sha256').update(value).digest('hex');
const errors = {'repeated-attribute': 'repeated attribute', 'attribute-values': 'attribute values',
  'algorithm-protection': 'algorithm protection', 'attribute-order': 'attribute order'};

const stored = responses.cases.find(({id}) => id === 'stored-response');
const response = base64(stored.responseDerBase64);

function changed(bytes, changes) {
  for (const {at, remove, insertHex} of [...changes].reverse())
    bytes = Buffer.concat([bytes.subarray(0, at), Buffer.from(insertHex, 'hex'),
      bytes.subarray(at + remove)]);
  return bytes;
}

test('the vector states synthetic times, its inputs and a rule for each result', () => {
  assert.deepEqual([vector.issuedByTsa, vector.timesAreSynthetic], [false, true]);
  assert.equal(vector.rsaResponseSha256, digest(response));
  assert.deepEqual(new Set([...vector.cases, ...vector.rsa].map(({expected}) => expected)),
    new Set(['read', ...Object.keys(vector.rules)]));
  assert.equal(new Set([...vector.cases, ...vector.rsa].map(({id}) => id)).size, vector.rsa.length);
});

test('a token is read only with one attribute of each type, one value and its own algorithms', async context => {
  for (const {id, genTime, tokenDerSha256, tokenDerBase64, expected} of
      present('timestamp-signed-attributes.json', 'cases', vector.cases))
    await context.test(id, () => {
      const token = base64(tokenDerBase64);
      assert.equal(digest(token), tokenDerSha256);
      const check = () => checkFixedToken(token, operation, base64(vector.rootDerBase64));
      if (expected === 'read') assert.equal(check().genTime, genTime);
      else assert.throws(check, ({message}) => message.split('\n')[0] === errors[expected]);
    });
});

test('the superseded result is in its vector and is another refusal now', () => {
  assert.equal(vector.superseded.length, 1);
  const [{vector: name, group, id, stated, expected}] = vector.superseded;
  assert(![stated, expected].includes('read') && stated !== expected);
  const list = present(name, group, JSON.parse(read(name))[group]);
  assert.equal(list.find(item => item.id === id).expected, expected);
});

// A change breaks the signature, so the name of the result shows the rule.
test('an RSA response follows the same rules for its attributes', async context => {
  for (const {id, changes, expected} of
      present('timestamp-signed-attributes.json', 'rsa', vector.rsa))
    await context.test(id, () => {
      const check = () => readRsaResponse({response: changed(response, changes),
        request: base64(stored.requestDerBase64), covered: base64(responses.coveredBase64[stored.covered]),
        root: base64(responses.rootsDerBase64.root)});
      if (expected === 'read') check();
      else assert.throws(check, {message: expected});
    });
});
