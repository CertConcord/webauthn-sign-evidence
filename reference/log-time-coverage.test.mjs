import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {readOperationRecord} from './covered-record.mjs';
import {evidenceBytes, keyEnd} from './log-key-end.mjs';
import {syntheticJwsLogEntry, syntheticRecordLogEntry, verifySyntheticRecordLogProof,
  verifySyntheticTiledLogProof} from './log-proof.mjs';
import {configured, contents, coverage, coverageAt, coveredBytes, holds, input, ruleOrder, signatures, vector,
  verifierOf} from './log-time.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const recordForm = JSON.parse(read('covered-record-form.json'));
const operation = read('operation-evidence.json');
const base64 = value => Buffer.from(value, 'base64');
const sha256 = value => createHash('sha256').update(value).digest('hex');

test('after the end of trust in a log key a time counts only under an earlier token', async context => {
  for (const {id, proof, timeSource, validationTime, evidence, expected, chainRule}
    of [...keyEnd.cases, ...ruleOrder.keyEnd])
    await context.test(id, () => assert.deepEqual(
      coverageAt(proof, configured(timeSource), validationTime, evidenceBytes(evidence)),
      [expected, ...(chainRule ? [chainRule] : [])]));
});

test('each case gives the recorded decision', async context => {
  for (const {id, proof, timeSource, expected} of vector.cases)
    await context.test(id, () =>
      assert.equal(coverage(proof, configured(timeSource)), expected));
});

test('the first condition that fails gives the result of a log time', async context => {
  for (const {id, proof, timeSource, verificationTime, previousCheckpoint, expected} of ruleOrder.logTime)
    await context.test(id, () => assert.equal(coverage(proof, configured(timeSource), verificationTime,
      undefined, previousCheckpoint), expected));
});

test('a record with another key or another signed content has the other two values', () => {
  const [record, signed, own] = [coveredBytes('anotherKey'), coveredBytes('anotherContent'), operation]
    .map(readOperationRecord);
  assert.deepEqual([record.signature, record.content], [own.signature, own.content]);
  assert.equal(record.publicKey.equals(own.publicKey), false);
  assert.deepEqual([signed.signature, signed.publicKey], [own.signature, own.publicKey]);
  assert.equal(signed.content.equals(own.content), false);
});

test('the proofs differ only as their names say', () => {
  const refusals = {timestampZero: 'ML-DSA-87 checkpoint timestamp is zero',
    damagedConsistencyPath: 'Checkpoint consistency proof failed'};
  for (const [name, item] of Object.entries(vector.proofs)) {
    const {covered, proof, policy} = input(name);
    const run = () => verifierOf(covered)(coveredBytes(covered), proof, policy);
    if (refusals[name]) {
      assert.throws(run, {message: refusals[name]}, name);
      continue;
    }
    const result = run();
    assert.deepEqual([result.index, result.previousSize, result.currentSize],
      [item.entryIndex, 3, 5], name);
    assert.deepEqual([result.previousCheckpointTimestamp, result.checkpointTimestamp],
      [item.previousTime, item.time].map(time => String(Date.parse(time) / 1000)), name);
  }
});

test('the times are synthetic and no covered signature is new', () => {
  assert.equal(vector.timesAreSynthetic, true);
  for (const {time} of Object.values(vector.proofs))
    assert(!time || time < vector.checkpointsGeneratedOn);
  assert(vector.checkpointsGeneratedOn > vector.classicalDeadline.slice(0, 10));
  assert.equal(sha256(base64(vector.covered.signatureOnly.bytesBase64)),
    signatures.operation.signatureHash);
  assert.equal(sha256(Buffer.from(JSON.parse(coveredBytes('otherSignature'))
    .signingOperation.signatureHex, 'hex')), signatures.jws.signatureHash);
});

test('an entry shows a digest of its input, not that the input is a JWS', () => {
  for (const {id, kind, hex, result, expected} of vector.entries) {
    const entry = () => (kind === 'jws' ? syntheticJwsLogEntry : syntheticRecordLogEntry)(
      Buffer.from(hex, 'hex'));
    if (result === 'accepted') assert.equal(entry().toString('hex'), expected, id);
    else assert.throws(entry,
      {message: 'Complete record is empty or outside the synthetic size bound'}, id);
  }
});

test('the entry of a record is not the entry of a JWS with the same bytes', () => {
  const bytes = coveredBytes('jws');
  const [record, compact] = [syntheticRecordLogEntry(bytes), syntheticJwsLogEntry(bytes)];
  assert.equal(record.subarray(0, 7).toString('ascii'), 'CCWRL1\0');
  assert.deepEqual(record.subarray(7), compact.subarray(7));
  assert.notDeepEqual(record, compact);
  const message = 'Logged entry differs from the complete JWS digest entry';
  const {proof, policy} = input('jws');
  assert.throws(() => verifySyntheticRecordLogProof(bytes, proof, policy), {message});
  const ordinary = input('ordinary');
  assert.throws(() => verifySyntheticTiledLogProof(operation, ordinary.proof, ordinary.policy),
    {message});
});

test('only the bytes of the JWS itself hold its signature and content, and no JWS holds its key', () => {
  const bytes = coveredBytes('jws'), {signatureHash, contentHex} = signatures.jws;
  const {signature, ...others} = contents('jws', bytes);
  assert.equal(sha256(signature), signatureHash);
  assert.deepEqual(others, {contentHex});
  assert.equal(holds('jws', signatures.jws, bytes), false);
  assert.equal(holds('jws', {signatureHash, contentHex}, bytes), false);
  // Without its highest bit each of these bytes is the one of the JWS.
  for (const place of bytes.keys()) {
    const changed = Buffer.from(bytes);
    changed[place] |= 0x80;
    assert.throws(() => contents('jws', changed), TypeError, `high bit in byte ${place}`);
  }
  for (const end of ['.', '.x', '=', '==', '\n', ' '])
    assert.throws(() => contents('jws', Buffer.concat([bytes, Buffer.from(end)])), TypeError, JSON.stringify(end));
});

test('a record has 1 to 131072 bytes and is copied', () => {
  assert.equal(syntheticRecordLogEntry(Buffer.alloc(131072)).length, 39);
  assert.throws(() => syntheticRecordLogEntry(Buffer.alloc(131073)), TypeError);
  assert.throws(() => syntheticRecordLogEntry('text'), TypeError);
  const first = syntheticRecordLogEntry(operation);
  first.fill(0);
  assert.equal(syntheticRecordLogEntry(operation).subarray(7).toString('hex'), sha256(operation));
});

test('only a record that all JSON parsers read alike holds the signature', async context => {
  for (const {id, expected, recordBase64} of recordForm.operation)
    await context.test(id, () => assert.equal(
      holds(id, signatures.operation, base64(recordBase64)), expected === 'covers'));
});
