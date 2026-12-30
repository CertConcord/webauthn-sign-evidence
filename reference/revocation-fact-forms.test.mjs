import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {chainInput, revocationInput, revocationsAt, tokenChain} from './token-chain.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const path = new URL('../vectors/revocation-fact-forms.json', import.meta.url);
const vector = JSON.parse(readFileSync(path));
const revoked = JSON.parse(read('timestamp-certificate-revoked.json'));
const operation = read('operation-evidence.json');

test('a fact in an unusual JSON form gives the recorded result', async context => {
  for (const {id, validationTime, evidence, revocationsJson, expected} of vector.cases)
    await context.test(id, () => assert.equal(tokenChain({validationTime,
      ...chainInput(revoked, evidence, {operation}), deadline: revoked.operationDeadline,
      revocations: revocationInput(revoked, JSON.parse(revocationsJson))}).result, expected));
});

test('the vector states its inputs, has unique names and the evidence of no-facts, and keeps the numbers', () => {
  assert.deepEqual([vector.issuedByTsa, vector.timesAreSynthetic, vector.signaturesMadeForThisVector], [false, true, false]);
  assert.equal(new Set(vector.cases.map(({id}) => id)).size, vector.cases.length);
  const {evidence} = revoked.chains.find(({id}) => id === 'no-facts');
  for (const item of vector.cases) assert.deepEqual(item.evidence, evidence, item.id);
  const texts = {'reason-4.0': '4.0', 'reason-4e0': '4e0', 'reason-minus-0.0': '-0.0', 'reason-1.0': '1.0',
    'reason-4-and-a-digit-below-the-precision': '4.00000000000000001', 'reason-4.5': '4.5', 'reason-1e400': '1e400',
    'reason-7.0': '7.0'};
  for (const [name, text] of Object.entries(texts))
    assert(vector.cases.find(({id}) => id === name).revocationsJson.endsWith(`"reason":${text}}]`), name);
});

test('the builder of the vector gives the same bytes again', () => {
  const directory = mkdtempSync(join(tmpdir(), 'webauthn-revocation-fact-forms-'));
  try {
    const copy = join(directory, 'vector.json');
    const builder = fileURLToPath(new URL('../tools/build-revocation-fact-form-vectors.mjs', import.meta.url));
    const result = spawnSync(process.execPath, [builder, copy], {encoding: 'utf8', timeout: 120_000});
    assert.equal(result.status, 0, result.stderr);
    assert(readFileSync(copy).equals(readFileSync(path)), 'other bytes');
  } finally {
    rmSync(directory, {recursive: true, force: true, maxRetries: 10});
  }
});

test('a list of facts with a missing element is refused, as one with undefined', () => {
  for (const facts of [Array(1), [undefined], 'facts', new Set()])
    assert.throws(() => revocationsAt('2027-01-01T00:00:00Z', facts), TypeError);
  assert.deepEqual(revocationsAt('2027-01-01T00:00:00Z', []), []);
});
