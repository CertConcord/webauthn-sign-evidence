import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {X509Certificate, createHash, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {checkFixedToken, elements} from './fixed-timestamp-token.mjs';
import {present} from './superseded.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const vector = JSON.parse(read('timestamp-certificate-form.json'));
const form = JSON.parse(read('timestamp-token-form.json'));
const operation = read('operation-evidence.json');
const base64 = value => Buffer.from(value, 'base64');
const digest = value => createHash('sha256').update(value).digest('hex');
const stored = base64(form.trustAnchorDerBase64);
const token = base64(form.read[0].token.tokenDerBase64);
const errors = {'root-form': 'root certificate form', 'signer-form': 'signer certificate form',
  'certificate-chain': 'certificate chain', 'message-digest': 'message digest',
  'gen-time': 'genTime'};
const refused = (check, rule) =>
  assert.throws(check, ({message}) =>
    message.split('\n')[0] === (rule === 'attribute-values' ? 'attribute values' : errors[rule]));

function changed(changes) {
  let bytes = stored;
  for (const {at, remove, insertHex} of [...changes].reverse())
    bytes = Buffer.concat([bytes.subarray(0, at), Buffer.from(insertHex, 'hex'),
      bytes.subarray(at + remove)]);
  return bytes;
}

test('the vector states synthetic times, its root and a rule for each result', () => {
  assert.deepEqual([vector.issuedByTsa, vector.timesAreSynthetic], [false, true]);
  assert.equal(vector.rootSha256, digest(stored));
  assert.deepEqual(Object.keys(errors), Object.keys(vector.rules));
  assert.deepEqual([...new Set([...vector.roots, ...vector.cases].map(item => item.expected))].sort(),
    ['read', ...Object.keys(errors)].sort());
});

test('a token is read only under a root of the stated form', async context => {
  for (const {id, changes, expected, validity} of present('timestamp-certificate-form.json', 'roots', vector.roots))
    await context.test(id, () => {
      const check = () => checkFixedToken(token, operation, changed(changes));
      if (expected !== 'read') return refused(check, expected);
      const result = check();
      assert.equal(result.genTime, form.read[0].token.genTime);
      if (validity) assert.deepEqual(Object.values(result.validity[1]),
        validity.map(time => BigInt(Date.parse(time)) * 1000n));
    });
});

test('a token is read only with a signer certificate of the stated form', async context => {
  for (const {id, token: name, root, expected} of
      present('timestamp-certificate-form.json', 'cases', vector.cases))
    await context.test(id, () => {
      const {genTime, tokenDerBase64} = vector.tokens[name];
      const check = () => checkFixedToken(base64(tokenDerBase64), operation,
        base64(vector.rootsDerBase64[root]));
      if (expected === 'read') assert.equal(check().genTime, genTime);
      else refused(check, expected);
    });
});

// So no signature refuses any of these tokens. OpenSSL does not verify the certificate with
// another algorithm or an unused bit, so the signature is taken from its DER.
test('every token has the stated hash and valid signatures up to the root', () => {
  const {publicKey} = new X509Certificate(base64(vector.rootsDerBase64.root));
  for (const {tokenDerSha256, tokenDerBase64} of Object.values(vector.tokens)) {
    const bytes = base64(tokenDerBase64);
    assert.equal(digest(bytes), tokenDerSha256);
    const [, wrapped] = elements(elements(bytes)[0].content);
    const [, , , certificates, signers] = elements(elements(wrapped.content)[0].content);
    const [certificate] = elements(certificates.content);
    const [signed, , signature] = elements(certificate.content);
    assert(verify(null, signed.raw, publicKey, signature.content.subarray(1)));
    const [, , , attributes, , tokenSignature] = elements(elements(signers.content)[0].content);
    const signedBytes = Buffer.from(attributes.raw);
    signedBytes[0] = 0x31;
    assert(verify(null, signedBytes, new X509Certificate(certificate.raw).publicKey,
      tokenSignature.content));
  }
});

// Some bytes are not read, and a change of them can leave a token that is read.
test('each error for a damaged root is the name of its rule', () => {
  const others = new Set(['root certificate form', 'root key', 'certificate chain']);
  for (let at = 0; at < stored.length; at++) {
    const bytes = Buffer.from(stored);
    bytes[at] ^= 0x80;
    try {
      checkFixedToken(token, operation, bytes);
    } catch ({message}) {
      assert(others.has(message.split('\n')[0]), `byte ${at}: ${message}`);
    }
  }
  for (const length of [0, 1, 4, 8, 200, stored.length - 1])
    refused(() => checkFixedToken(token, operation, stored.subarray(0, length)), 'root-form');
  refused(() => checkFixedToken(token, operation, Buffer.concat([stored, stored])), 'root-form');
  assert.throws(() => checkFixedToken(Buffer.alloc(0), operation, stored), /DER structure/);
});

test('the helper of the second reader answers after a key that it cannot read', () => {
  const [signed, , signature] = elements(elements(stored)[0].content);
  const keyHex = elements(elements(elements(signed.content)[6].content)[1].raw)[0].content
    .subarray(1).toString('hex');
  const request = {algorithm: 'ml-dsa-87', keyHex, messageHex: signed.raw.toString('hex'),
    signatureHex: signature.content.subarray(1).toString('hex')};
  const requests = [request, {...request, keyHex: keyHex.slice(2)}, request,
    {...request, algorithm: 'ed25519', keyHex: '00'}, {...request, messageHex: '00'}, request];
  const {stdout, status} = spawnSync(process.execPath,
    [fileURLToPath(new URL('../tools/second-reader/verify.mjs', import.meta.url))],
    {input: requests.map(value => JSON.stringify(value) + '\n').join(''), encoding: 'utf8'});
  assert.deepEqual([status, stdout.trim().split(/\r?\n/)],
    [0, ['true', 'false', 'true', 'false', 'false', 'true']]);
});

test('the attributes of one set in a name are in the order of DER', () => {
  const item = vector.roots.find(({id}) => id === 'issuer-with-two-attributes-in-one-set');
  const common = '300806035504030c0161', organization = '3008060355040a0c0162';
  const reversed = item.changes.map(change => ({...change,
    insertHex: change.insertHex.replace(new RegExp(common + organization), organization + common)}));
  assert.notDeepEqual(reversed, item.changes);
  refused(() => checkFixedToken(token, operation, changed(reversed)), 'root-form');
});
