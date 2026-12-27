import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {certificateForm} from './fixed-timestamp-token.mjs';
import {readRsaResponse, sameKeyIdentifier} from './rsa-timestamp-response.mjs';
import {present} from './superseded.mjs';

const path = new URL('../vectors/rsa-timestamp-root-form.json', import.meta.url);
const vector = JSON.parse(readFileSync(path));
const responses = JSON.parse(readFileSync(new URL('../vectors/rsa-timestamp-response.json', import.meta.url)));
const base64 = value => Buffer.from(value, 'base64');
const stored = responses.cases.find(({id}) => id === 'stored-response');
const root = base64(responses.rootsDerBase64.root), signer = base64(responses.rootsDerBase64.signer);
const response = base64(stored.responseDerBase64);
const given = {response, request: base64(stored.requestDerBase64),
  covered: base64(responses.coveredBase64[stored.covered]), root};
const refused = {message: 'certificate-chain'};
// Only the form of the extensions refuses a root that an earlier rule accepted.
const roots = present('rsa-timestamp-root-form.json', 'roots', vector.roots).map(item =>
  ({...item, condition: item.condition ?? (item.expected === 'read' ? undefined : 'extensions')}));

function changed(bytes, changes) {
  for (const {at, remove, insertHex} of [...changes].reverse())
    bytes = Buffer.concat([bytes.subarray(0, at), Buffer.from(insertHex, 'hex'),
      bytes.subarray(at + remove)]);
  return bytes;
}

test('the vector states its inputs and a condition for each refused case', () => {
  assert.deepEqual([vector.issuedByTsa, vector.signaturesMadeForThisVector], [false, false]);
  assert.deepEqual([vector.rootSha256, vector.signerSha256, vector.responseSha256],
    [root, signer, response].map(bytes => createHash('sha256').update(bytes).digest('hex')));
  const cases = [...vector.roots, ...vector.pairs, ...vector.responses];
  assert.deepEqual(new Set(cases.map(item => item.condition)),
    new Set([undefined, ...Object.keys(vector.conditions)]));
  for (const {id, expected, condition} of cases)
    assert.equal(expected, condition ? 'certificate-chain' : 'read', id);
});

test('a response is read only under a root of the stated form', async context => {
  for (const {id, changes, expected} of roots)
    await context.test(id, () => {
      const read = () => readRsaResponse({...given, root: changed(root, changes)});
      if (expected === 'read') assert.deepEqual(read().signer.raw, signer);
      else assert.throws(read, refused);
    });
});

// The key and the signature would refuse some of these roots too, under the same name.
test('the form alone refuses a root with a wrong form, and no other', async context => {
  const forms = ['one-certificate', 'signed-fields', 'names-of-the-certificate',
    'validity-period', 'extensions'];
  const signsNone = ['ca-certificate', 'certificate-signing'];
  for (const {id, changes, condition} of roots)
    await context.test(id, () => {
      const read = () => certificateForm(changed(root, changes), {rsa: true});
      if (forms.includes(condition)) assert.throws(read);
      else assert.equal(read().signsCertificates, !signsNone.includes(condition));
    });
});

test('a response is read only with a certificate of the stated form', async context => {
  for (const {id, changes} of vector.responses)
    await context.test(id, () =>
      assert.throws(() => readRsaResponse({...given, response: changed(response, changes)}), refused));
});

test('the key identifiers of the two certificates agree', async context => {
  for (const {id, signerChanges, rootChanges, expected} of vector.pairs)
    await context.test(id, () => {
      const forms = [changed(signer, signerChanges), changed(root, rootChanges)]
        .map(bytes => certificateForm(bytes, {rsa: true}));
      assert.equal(sameKeyIdentifier(...forms), expected === 'read');
    });
});

test('only the reader of the RSA responses reads an RSA certificate', () => {
  for (const bytes of [root, signer]) {
    certificateForm(bytes, {rsa: true});
    assert.throws(() => certificateForm(bytes));
  }
});

// Some bytes are not read, and a change of them can leave a response that is read.
test('each error for a damaged root is the name of the rule', () => {
  for (let at = 0; at < root.length; at++) {
    const bytes = Buffer.from(root);
    bytes[at] ^= 0x80;
    try {
      readRsaResponse({...given, root: bytes});
    } catch ({message}) {
      assert.equal(message, 'certificate-chain', 'byte ' + at);
    }
  }
  for (const length of [0, 1, 4, 8, 200, root.length - 1])
    assert.throws(() => readRsaResponse({...given, root: root.subarray(0, length)}), refused);
});

test('the builder gives the same vector again', () => {
  const directory = mkdtempSync(join(tmpdir(), 'webauthn-rsa-root-'));
  try {
    const copy = join(directory, 'vector.json');
    const builder = fileURLToPath(
      new URL('../tools/build-rsa-timestamp-root-form-vectors.mjs', import.meta.url));
    const result = spawnSync(process.execPath, [builder, copy], {encoding: 'utf8', timeout: 120_000});
    assert.equal(result.status, 0, result.stderr);
    // A failed deepEqual would compute the difference of the whole files.
    assert(readFileSync(copy).equals(readFileSync(path)), 'other bytes');
  } finally {
    rmSync(directory, {recursive: true, force: true, maxRetries: 10});
  }
});
