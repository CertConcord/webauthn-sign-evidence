import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {X509Certificate} from 'node:crypto';
import {mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {readRsaResponse} from './rsa-timestamp-response.mjs';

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
      const {signer, genTime, latest} = readRsaResponse(inputs(item));
      assert.deepEqual(signer.raw, base64(vector.rootsDerBase64.signer));
      assert.equal(latest, BigInt(genTime + 1000) * 1000n);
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
