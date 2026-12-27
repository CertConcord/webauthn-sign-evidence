import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {checkFixedToken} from './fixed-timestamp-token.mjs';
import {readRsaResponse} from './rsa-timestamp-response.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const vector = JSON.parse(read('timestamp-certificate-no-revocation-extension.json'));
const responses = JSON.parse(read('rsa-timestamp-response.json'));
const operation = read('operation-evidence.json');
const base64 = value => Buffer.from(value, 'base64');
const root = name => base64(vector.rootsDerBase64[name]);
const stored = responses.cases.find(({id}) => id === 'stored-response');
const NO_REV_AVAIL = Buffer.from('0603551d38', 'hex');

test('the vector states synthetic times and a rule for each refusal', () => {
  assert.deepEqual([vector.issuedByTsa, vector.timesAreSynthetic], [false, true]);
  assert.deepEqual(new Set(vector.cases.map(({expected}) => expected)),
    new Set(['read', ...Object.keys(vector.rules)]));
  for (const {tokenDerSha256, tokenDerBase64} of Object.values(vector.tokens))
    assert.equal(createHash('sha256').update(base64(tokenDerBase64)).digest('hex'), tokenDerSha256);
});

// The control has the same value under another identifier and is read, so the identifier decides.
test('a certificate with the noRevAvail extension is refused, critical or not', async context => {
  for (const {id, token, rsaRoot, expected} of vector.cases)
    await context.test(id, () => {
      const holder = token ? base64(vector.tokens[token].tokenDerBase64) : root(rsaRoot);
      assert.equal(holder.includes(NO_REV_AVAIL), expected !== 'read');
      const check = () => token ? checkFixedToken(holder, operation, root('root')) :
        readRsaResponse({response: base64(stored.responseDerBase64), root: holder,
          request: base64(stored.requestDerBase64), covered: base64(responses.coveredBase64[stored.covered])});
      if (expected === 'read') check();
      else assert.throws(check, ({message}) => message.split('\n')[0] ===
        {'signer-form': 'signer certificate form', 'certificate-chain': 'certificate-chain'}[expected]);
    });
});
