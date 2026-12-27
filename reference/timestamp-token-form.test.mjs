import assert from 'node:assert/strict';
import {X509Certificate, createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {checkFixedToken, elements, latestTime} from './fixed-timestamp-token.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const vector = JSON.parse(read('timestamp-token-form.json'));
const responses = JSON.parse(read('optional-jws-response.json'));
const operation = read('operation-evidence.json');
const base64 = value => Buffer.from(value, 'base64');
const digest = (algorithm, value) => createHash(algorithm).update(value).digest('hex');
const anchor = base64(vector.trustAnchorDerBase64);
const check = (token, root = anchor) => checkFixedToken(token, operation, root);
// Node adds the compared values below the first line of some messages.
const refuses = (run, error) => assert.throws(run, ({message}) => {
  assert.equal(message.split('\n')[0], error);
  return true;
});
const valid = () => base64(vector.read[0].token.tokenDerBase64);

test('the vector pins the covered bytes and the tokens', () => {
  assert.equal(digest('sha512', operation), vector.covered.operation.sha512);
  for (const {token} of [...vector.read, ...vector.refused, {token: vector.changedSignatureLine},
    ...Object.values(vector.renewals).map(token => ({token}))])
    assert.equal(digest('sha256', base64(token.tokenDerBase64)), token.tokenDerSha256);
});

test('a leap day and midnight written as the next day are read', () => {
  for (const {id, latestTime: expected, token} of vector.read)
    assert.equal(latestTime(check(base64(token.tokenDerBase64))),
      BigInt(Date.parse(expected)) * 1000n, id);
});

test('a validly signed token with a wrong form is refused', async context => {
  for (const {id, error, token} of vector.refused)
    await context.test(id, () => {
      assert.equal(token.covered, 'operation');
      refuses(() => check(base64(token.tokenDerBase64)), error);
    });
});

test('a root that is no CA or has another name is refused', async context => {
  for (const {id, error, anchorDerBase64} of vector.refusedAnchors)
    await context.test(id, () => {
      const root = base64(anchorDerBase64);
      assert.deepEqual(new X509Certificate(root).publicKey.export({type: 'spki', format: 'der'}),
        new X509Certificate(anchor).publicKey.export({type: 'spki', format: 'der'}));
      refuses(() => check(valid(), root), error);
    });
});

// Writes the enclosing lengths again after a change of the content.
function wrap(tag, ...parts) {
  const content = Buffer.concat(parts);
  const size = content.length.toString(16);
  const length = Buffer.from(size.length % 2 ? '0' + size : size, 'hex');
  assert(content.length >= 0x80);
  return Buffer.concat([Buffer.from([tag, 0x80 | length.length]), length, content]);
}
const signerCertificate = token => {
  const [, wrapped] = elements(elements(token)[0].content);
  return elements(elements(elements(wrapped.content)[0].content)[3].content)[0].raw;
};
function withSigner(certificate) {
  const [type, wrapped] = elements(elements(valid())[0].content);
  const parts = elements(elements(wrapped.content)[0].content).map(node => node.raw);
  parts[3] = wrap(0xa0, certificate);
  return wrap(0x30, type.raw, wrap(0xa0, wrap(0x30, ...parts)));
}

test('an RSA root or an RSA signer certificate is refused', () => {
  refuses(() => check(valid(), new X509Certificate(responses.testRootPem).raw), 'root key');
  refuses(() => check(withSigner(new X509Certificate(responses.testLeafPem).raw)), 'signer key');
});

// The check of a certificate signature in Node.js does not refuse Ed25519 points of small order.
// It runs only after both keys are known to be ML-DSA-87 keys, so no Ed25519 key reaches it.
test('an Ed25519 root or an Ed25519 signer certificate is refused for its key', () => {
  const {identityEncodingsHex: [identity]} = JSON.parse(read('ed25519-public-key-boundary.json')).anyInputSignature;
  const ordinary = JSON.parse(read('optional-jws.json')).publicKeySpkiDerHex;
  for (const spki of [ordinary, ordinary.slice(0, 24) + identity]) {
    const withKey = certificate => {
      const [signed, ...rest] = elements(elements(certificate)[0].content);
      const fields = elements(signed.content).map(node => node.raw);
      fields[6] = Buffer.from(spki, 'hex');
      const changed = wrap(0x30, wrap(0x30, ...fields), ...rest.map(node => node.raw));
      assert.equal(new X509Certificate(changed).publicKey.asymmetricKeyType, 'ed25519');
      return changed;
    };
    refuses(() => check(valid(), withKey(anchor)), 'root key');
    refuses(() => check(withSigner(withKey(signerCertificate(valid())))), 'signer key');
  }
});

test('a changed type or algorithm outside the signed parts is refused', async context => {
  const node = (bytes, ...path) =>
    path.reduce((parent, index) => elements(parent.content)[index], {content: bytes});
  for (const [error, ...path] of [
    ['signed-data', 0, 0],
    ['eContentType', 0, 1, 0, 2, 0],
    ['digest algorithm', 0, 1, 0, 4, 0, 2],
    ['signature algorithm', 0, 1, 0, 4, 0, 4],
  ])
    await context.test(error, () => {
      const token = valid();
      const {raw} = node(token, ...path);
      raw[raw.length - 1] ^= 1;
      refuses(() => check(token), error);
    });
  await context.test('certificate set tag', () => {
    const token = valid();
    node(token, 0, 1, 0, 3).raw[0] = 0xa1;
    refuses(() => check(token), 'DER structure');
  });
  await context.test('bytes after the token', () => {
    refuses(() => check(Buffer.concat([valid(), Buffer.from('0500', 'hex')])),
      'trailing token bytes');
  });
});

test('lengths are definite, minimal and inside the input', () => {
  const hex = value => Buffer.from(value, 'hex');
  assert.deepEqual(elements(hex('30000500')).map(item => item.tag), [0x30, 0x05]);
  assert.equal(elements(hex('308180' + '00'.repeat(128)))[0].content.length, 128);
  for (const [bytes, message] of [
    ['30800000', 'DER length form'],
    ['3084000000800000', 'DER length form'],
    ['308201', 'DER length form'],
    ['30817f' + '00'.repeat(127), 'DER minimal length'],
    ['30820080' + '00'.repeat(128), 'DER minimal length'],
    ['300201', 'DER content length'],
    ['30', 'DER content length'],
  ])
    refuses(() => elements(hex(bytes)), message);
});
