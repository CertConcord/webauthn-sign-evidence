import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {X509Certificate} from 'node:crypto';
import {mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {certificateForm, timeMicros} from './fixed-timestamp-token.mjs';
import {readRsaResponse, readRsaTstInfo} from './rsa-timestamp-response.mjs';

const path = new URL('../vectors/rsa-timestamp-response.json', import.meta.url);
const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('rsa-timestamp-response.json');
const base64 = value => Buffer.from(value, 'base64');
const inputs = item => ({response: base64(item.responseDerBase64),
  request: base64(item.requestDerBase64), covered: base64(vector.coveredBase64[item.covered]),
  root: base64(vector.rootsDerBase64[item.root])});

function inDirectory(use) {
  const directory = mkdtempSync(join(tmpdir(), 'webauthn-rsa-response-'));
  try {
    return use(directory);
  } finally {
    rmSync(directory, {recursive: true, force: true, maxRetries: 10});
  }
}

// A form is a case with other bytes at some offsets of its response or request.
function formed({id, of, in: member, changes, expected}) {
  const item = vector.cases.find(other => other.id === of);
  const bytes = base64(item[member + 'DerBase64']);
  const parts = [];
  let end = 0;
  for (const {at, remove, insertHex} of changes) {
    assert(at >= end && at + remove <= bytes.length, id);
    parts.push(bytes.subarray(end, at), Buffer.from(insertHex, 'hex'));
    end = at + remove;
  }
  parts.push(bytes.subarray(end));
  return {...item, id, expected, [member + 'DerBase64']: Buffer.concat(parts).toString('base64')};
}

test('each RSA response gives the stated result', async context => {
  for (const item of [...vector.cases, ...vector.forms.map(formed)])
    await context.test(item.id, () => {
      if (item.expected !== 'counts')
        return assert.throws(() => readRsaResponse(inputs(item)), {message: item.expected});
      const {signer, genTimeMicros, latest} = readRsaResponse(inputs(item));
      assert.deepEqual(signer.raw, base64(vector.rootsDerBase64.signer));
      assert.equal(latest, genTimeMicros + 1000000n);
    });
});

test('OpenSSL also accepts each RSA response that counts', () => {
  const {testVerificationEpochSeconds} = load('later-timestamp.json');
  inDirectory(directory => {
    const [response, request, root] = ['response.der', 'request.der', 'root.pem']
      .map(name => join(directory, name));
    for (const item of vector.cases.filter(({expected}) => expected === 'counts')) {
      const given = inputs(item);
      writeFileSync(response, given.response);
      writeFileSync(request, given.request);
      writeFileSync(root, new X509Certificate(given.root).toString());
      const result = spawnSync('openssl', ['ts', '-verify', '-in', response, '-queryfile', request,
        '-CAfile', root, '-attime', String(testVerificationEpochSeconds)],
      {encoding: 'utf8', timeout: 120_000});
      if (result.error) throw result.error;
      assert.equal(result.status, 0, item.id + ' ' + result.stderr);
    }
  });
});

test('the builder gives the same vector again', () => {
  inDirectory(directory => {
    const copy = join(directory, 'vector.json');
    const builder = fileURLToPath(
      new URL('../tools/build-rsa-timestamp-response-vectors.mjs', import.meta.url));
    const result = spawnSync(process.execPath, [builder, copy], {encoding: 'utf8', timeout: 120_000});
    assert.equal(result.status, 0, result.stderr);
    // A failed deepEqual would compute the difference of the whole files.
    assert(readFileSync(copy).equals(readFileSync(path)), 'other bytes');
  });
});

// The TSTInfo of the stored response, the subject that it names and the bytes that it covers.
function storedTstInfo() {
  const item = vector.cases[0], {response, covered, root} = inputs(item);
  const marker = Buffer.from('060b2a864886f70d0109100104a0', 'hex');
  // After the content type: [0] and an OCTET STRING, each with a length of one or two bytes.
  const skip = at => ({start: at + 2 + (response[at + 1] > 0x80 ? response[at + 1] - 0x80 : 0),
    length: response[at + 1] > 0x80 ? response.readUIntBE(at + 2, response[at + 1] - 0x80) : response[at + 1]});
  const octets = skip(skip(response.indexOf(marker) + marker.length - 1).start);
  const bytes = Buffer.from(response.subarray(octets.start, octets.start + octets.length));
  const {signer} = readRsaResponse({response, request: inputs(item).request, covered, root});
  return {bytes, covered, signer, root};
}

test('the TSTInfo of an RSA token has one second of accuracy, no extensions and no year 0000', () => {
  const {bytes, covered, signer} = storedTstInfo();
  const subject = certificateForm(signer.raw, {rsa: true}).subject;
  const read = changed => readRsaTstInfo(changed, covered, subject);
  assert.equal(typeof read(bytes).micros, 'bigint');
  const twoSeconds = Buffer.from(bytes);
  twoSeconds[twoSeconds.indexOf(Buffer.from('3003020101', 'hex')) + 4] = 2;
  assert.throws(() => read(twoSeconds), /token-form/);
  // [1] extensions after the tsa field, with the length of the SEQUENCE raised by its four bytes.
  assert.deepEqual([bytes[1], bytes[2] < 0xfc], [0x81, true]);
  const extended = Buffer.concat([bytes, Buffer.from('a1023000', 'hex')]);
  extended[2] += 4;
  assert.throws(() => read(extended), /token-form/);
  const yearZero = Buffer.from(bytes);
  yearZero.write('0000', yearZero.indexOf(Buffer.from('180f', 'hex')) + 2, 'latin1');
  assert.throws(() => read(yearZero), /token-form/);
  assert.throws(() => timeMicros('00000101000000Z'), /genTime/);
});

// The DER element with the addition at the end of the first element that the test finds, and with
// the lengths of the elements around it written again.
function extended(element, found, addition) {
  const long = element[1] > 0x80 ? element[1] - 0x80 : 0;
  const content = element.subarray(2 + long);
  const write = body => {
    const length = body.length < 0x80 ? [body.length] :
      body.length < 0x100 ? [0x81, body.length] : [0x82, body.length >> 8, body.length & 0xff];
    return Buffer.concat([Buffer.from([element[0], ...length]), body]);
  };
  if (found(element[0], content)) return write(Buffer.concat([content, addition]));
  if (!(element[0] & 0x20)) return element;
  const children = [];
  for (let at = 0; at < content.length;) {
    const count = content[at + 1] > 0x80 ? content[at + 1] - 0x80 : 0;
    const size = 2 + count + (count ? content.readUIntBE(at + 2, count) : content[at + 1]);
    children.push(content.subarray(at, at + size));
    at += size;
  }
  const changed = children.map(child => extended(child, found, addition));
  return changed.every((child, index) => child === children[index]) ? element : write(Buffer.concat(changed));
}

test('a SigningCertificateV2 beside the SigningCertificate is refused', () => {
  const item = vector.cases[0], stored = inputs(item);
  const messageDigest = Buffer.from('06092a864886f70d010904', 'hex');
  const signedAttributes = (tag, content) => tag === 0xa0 && content[0] === 0x30 && content[2] === 0x06 &&
    content.includes(messageDigest);
  const second = Buffer.from('3011060b2a864886f70d010910022f31023000', 'hex');
  const response = extended(stored.response, signedAttributes, second);
  assert.equal(response.length >= stored.response.length + second.length, true);
  // The rule comes before the signature, which the added attribute breaks as well.
  assert.throws(() => readRsaResponse({...stored, response}), /certificate-identifier/);
});
