import assert from 'node:assert/strict';
import {X509Certificate, createHash, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {checkFixedToken, elements} from './fixed-timestamp-token.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const vector = JSON.parse(read('timestamp-token-fields.json'));
const operation = read('operation-evidence.json');
const base64 = value => Buffer.from(value, 'base64');
const digest = (algorithm, value) => createHash(algorithm).update(value).digest();
const anchor = base64(vector.trustAnchorDerBase64);
const errors = {
  'token-certificates': 'DER structure', 'token-crls': 'DER structure',
  'token-extensions': 'DER structure', 'token-imprint-algorithm': 'message imprint',
  'token-nonce': 'DER structure', 'token-one-signer': 'DER structure',
  'token-signer-algorithm': 'digest algorithm', 'token-signer-identifier': 'DER structure',
  'token-tsa': 'DER structure',
};

test('the vector pins the covered bytes, the tokens and a source for each rule', () => {
  assert.equal(digest('sha512', operation).toString('hex'), vector.covered.operation.sha512);
  for (const {token} of vector.tokens)
    assert.equal(digest('sha256', base64(token.tokenDerBase64)).toString('hex'),
      token.tokenDerSha256);
  const used = vector.tokens.flatMap(({rule}) => rule ?? []);
  assert.deepEqual([...new Set(used)].sort(), Object.keys(vector.rules));
  assert.deepEqual(Object.keys(errors), Object.keys(vector.rules));
});

test('each token gives the recorded result', async context => {
  for (const {id, result, rule, expected, token} of vector.tokens)
    await context.test(id, () => {
      const check = () => checkFixedToken(base64(token.tokenDerBase64), operation, anchor);
      if (result === 'accepted') {
        const {genTime, accuracyMicros} = check();
        assert.deepEqual({genTime, accuracyMicros: Number(accuracyMicros)}, expected);
      } else
        assert.throws(check, ({message}) => message.split('\n')[0] === errors[rule]);
    });
});

// The refused tokens differ from the control case in their form only.
test('every SignerInfo has a valid signature over the signed content', () => {
  const [signerNode] = elements(elements(elements(elements(elements(
    base64(vector.tokens[0].token.tokenDerBase64))[0].content)[1].content)[0].content)[3].content);
  const signer = new X509Certificate(signerNode.raw);
  const root = new X509Certificate(anchor);
  assert(signer.checkIssued(root) && signer.verify(root.publicKey));
  for (const {id, token} of vector.tokens) {
    const [contentInfo] = elements(base64(token.tokenDerBase64));
    const parts = elements(elements(elements(contentInfo.content)[1].content)[0].content);
    const [{content: info}] = elements(elements(parts[2].content)[1].content);
    const signers = elements(parts.at(-1).content);
    assert.equal(signers.length, id === 'two-signer-infos' ? 2 : 1, id);
    for (const {content} of signers) {
      const [, , algorithm, attributes, , signature] = elements(content);
      const hash = id === 'signer-with-sha3-512' ? 'sha3-512' : 'sha512';
      assert.equal(algorithm.raw.includes(Buffer.from('60864801650304020a', 'hex')),
        hash === 'sha3-512', id);
      assert(attributes.raw.includes(digest(hash, info)), id);
      const signedBytes = Buffer.from(attributes.raw);
      signedBytes[0] = 0x31;
      assert(verify(null, signedBytes, signer.publicKey, signature.content), id);
    }
  }
});
