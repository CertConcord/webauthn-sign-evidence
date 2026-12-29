import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {certificateForm, elements, integer} from './fixed-timestamp-token.mjs';
import {readRsaResponse} from './rsa-timestamp-response.mjs';

const path = new URL('../vectors/rsa-timestamp-key-exponent.json', import.meta.url);
const vector = JSON.parse(readFileSync(path));
const given = JSON.parse(readFileSync(new URL('../vectors/rsa-timestamp-response.json', import.meta.url)));
const base64 = value => Buffer.from(value, 'base64');
const certificates = {roots: base64(given.rootsDerBase64.root), signers: base64(given.rootsDerBase64.signer)};
const changed = (bytes, changes) => [...changes].reverse().reduce((value, {at, remove, insertHex}) =>
  Buffer.concat([value.subarray(0, at), Buffer.from(insertHex, 'hex'), value.subarray(at + remove)]), bytes);
const inside = bytes => elements(elements(bytes)[0].content);
// The two numbers of the RSA key in a certificate, without a check of its form.
function numbersOf(certificate) {
  const [, bits] = inside(inside(inside(certificate)[0].raw)[6].raw);
  return inside(bits.content.subarray(1)).map(integer);
}

for (const [group, certificate] of Object.entries(certificates))
  test('a certificate has the form only with an exponent inside the limits: ' + group, async context => {
    const [modulus] = numbersOf(certificate);
    const exponents = {one: 1n, two: 2n, three: 3n, four: 4n, 65536: 65536n, 65537: 65537n, 'two-below-the-modulus': modulus - 2n,
      'one-below-the-modulus': modulus - 1n, 'the-modulus': modulus, 'two-above-the-modulus': modulus + 2n};
    assert.deepEqual(vector[group].map(({id}) => id).sort(), Object.keys(exponents).sort());
    for (const {id, changes, expected} of vector[group])
      await context.test(id, () => {
        const bytes = changed(certificate, changes);
        assert.deepEqual(numbersOf(bytes), [modulus, exponents[id]]);
        const read = () => certificateForm(bytes, {rsa: true});
        if (expected === 'read') read();
        else assert.throws(read);
      });
  });

test('a response that anyone can make is refused, and the stored one is read', async context => {
  const {requestDerBase64, covered} = given.cases.find(({id}) => id === 'stored-response');
  for (const {id, responseDerBase64, rootDerBase64, expected} of vector.responses)
    await context.test(id, () => {
      const read = () => readRsaResponse({response: base64(responseDerBase64), request: base64(requestDerBase64),
        covered: base64(given.coveredBase64[covered]), root: base64(rootDerBase64)});
      if (expected === 'read') assert.equal(read().genTimeMicros, BigInt(Date.parse('2026-11-27T01:33:40Z')) * 1000n);
      else assert.throws(read, {message: expected});
    });
});

// Without the rule on the exponent, nothing else refuses the forged response.
test('both signatures of the forged response verify under its keys', () => {
  const {responseDerBase64, rootDerBase64} = vector.responses.find(({id}) => id === 'forged-under-exponent-one');
  const root = base64(rootDerBase64), response = base64(responseDerBase64);
  const signed = inside(inside(inside(response)[1].raw)[1].content);
  const [certificate] = elements(signed[3].content), [signerInfo] = elements(signed[4].content);
  const keyOf = bytes => createPublicKey({key: inside(inside(bytes)[0].raw)[6].raw, format: 'der', type: 'spki'});
  const [content, , signature] = inside(certificate.raw), [, , , attributes, , value] = elements(signerInfo.content);
  assert.equal(verify('sha256', content.raw, keyOf(root), signature.content.subarray(1)), true);
  const attributeBytes = Buffer.concat([Buffer.from([0x31]), attributes.raw.subarray(1)]);
  assert.equal(verify('sha256', attributeBytes, keyOf(certificate.raw), value.content), true);
  assert.deepEqual([root, certificate.raw].map(bytes => numbersOf(bytes)[1]), [1n, 1n]);
});

test('the vector states its inputs, and its builder gives the same bytes again', () => {
  assert.deepEqual([vector.issuedByTsa, vector.signaturesMadeForThisVector], [false, false]);
  assert.deepEqual([vector.rootSha256, vector.signerSha256],
    Object.values(certificates).map(bytes => createHash('sha256').update(bytes).digest('hex')));
  for (const {id, expected, condition} of [vector.roots, vector.signers, vector.responses].flat())
    assert.deepEqual([expected, condition], expected === 'read' ? ['read', undefined] : ['certificate-chain', 'signed-fields'], id);
  const directory = mkdtempSync(join(tmpdir(), 'webauthn-rsa-exponent-'));
  try {
    const copy = join(directory, 'vector.json');
    const builder = fileURLToPath(new URL('../tools/build-rsa-key-exponent-vectors.mjs', import.meta.url));
    const result = spawnSync(process.execPath, [builder, copy], {encoding: 'utf8', timeout: 120_000});
    assert.equal(result.status, 0, result.stderr);
    assert(readFileSync(copy).equals(readFileSync(path)), 'other bytes');
  } finally {
    rmSync(directory, {recursive: true, force: true, maxRetries: 10});
  }
});
