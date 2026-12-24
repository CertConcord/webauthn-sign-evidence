import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {checkFixedToken, isBefore, latestTime} from './fixed-timestamp-token.mjs';
import {restoreSyntheticLogProofArtifact, verifySyntheticTiledLogProof} from './log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('log-checkpoint-coverage.json');
const form = load('timestamp-token-form.json');
const log = load('log-proof.json');
const policy = load('log-test-policy.json');
const jws = Buffer.from(load('optional-jws.json').compactAscii, 'ascii');
const base64 = value => Buffer.from(value, 'base64');
const digest = (algorithm, value) => createHash(algorithm).update(value).digest('hex');
const anchor = base64(vector.trustAnchorDerBase64);
const artifact = base64(log.proofArtifactBase64);
const coveredBytes = name => base64(vector.covered[name].bytesBase64);

const result = verifySyntheticTiledLogProof(jws, restoreSyntheticLogProofArtifact(artifact), {
  origin: policy.origin, keyName: policy.keyName, keyIdHex: policy.keyIdHex,
  publicKeyRawHex: policy.publicKeyRawHex,
  previousCheckpointNoteBytes: base64(policy.previousCheckpointBase64),
});
// classicalSignatures lists the previous checkpoint first, then the current one.
const verified = {
  previous: {signature: result.classicalSignatures[0], noteSha256: result.previousCheckpointSha256},
  current: {signature: result.classicalSignatures[1], noteSha256: result.checkpointSha256},
};

function signatureHashes(note) {
  const text = note.toString('utf8');
  return text.slice(text.lastIndexOf('\n\n') + 2, -1).split('\n')
    .map(line => digest('sha256', base64(line.slice(line.lastIndexOf(' ') + 1)).subarray(4)));
}

// Reads the log key and complete checkpoints from covered bytes; other bytes hold neither.
function contents(bytes) {
  let value;
  try {
    value = JSON.parse(bytes.toString('utf8'));
  } catch {
    return {notes: []};
  }
  if (value.format === 'synthetic-log-checkpoint-record-v1')
    return {publicKeyRawHex: value.publicKeyRawHex, notes: value.checkpointNotesBase64.map(base64)};
  return {notes: [Buffer.from(restoreSyntheticLogProofArtifact(bytes).checkpointNoteBytes)]};
}

// Example caller. Each listed signature needs its own coverage: a token created
// before the deadline whose covered bytes hold the log key and the whole
// checkpoint that the verifier read. The whole checkpoint includes the signature.
function counts({noteSha256}, tokens, deadline = vector.classicalDeadline) {
  return tokens.some(name => {
    const changed = name === 'changedSignatureLine';
    const token = changed ? form.changedSignatureLine : vector.tokens[name];
    const bytes = changed ? base64(form.covered[name].bytesBase64) : coveredBytes(token.covered);
    const latest = latestTime(checkFixedToken(base64(token.tokenDerBase64), bytes,
      changed ? base64(form.trustAnchorDerBase64) : anchor));
    const {publicKeyRawHex, notes} = contents(bytes);
    return isBefore(latest, deadline) && publicKeyRawHex === policy.publicKeyRawHex &&
      notes.some(note => digest('sha256', note) === noteSha256);
  });
}

test('the result lists the previous checkpoint signature before the current one', () => {
  assert.equal(result.classicalSignatures.length, 2);
  assert(result.classicalSignatures.every(item => item.role === 'log-checkpoint'));
  assert.deepEqual(signatureHashes(base64(policy.previousCheckpointBase64)),
    [verified.previous.signature.signatureHash]);
  assert.deepEqual(signatureHashes(base64(log.proof.checkpointNoteBase64)),
    [verified.current.signature.signatureHash]);
});

test('the stored proof artifact holds neither the previous checkpoint nor the log key', () => {
  assert.deepEqual(coveredBytes('proofArtifact'), artifact);
  for (const stored of [artifact, base64(log.newFrozenOuterSnapshotBase64)]) {
    const text = stored.toString('utf8');
    for (const absent of [policy.previousCheckpointBase64, policy.publicKeyRawHex])
      assert.equal(text.includes(absent), false);
  }
  const outer = JSON.parse(base64(log.newFrozenOuterSnapshotBase64));
  assert.equal(outer.unverifiedLogArtifactBase64, log.proofArtifactBase64);
});

test('every token is valid for its covered bytes', () => {
  for (const [name, item] of Object.entries(vector.covered)) {
    assert.equal(coveredBytes(name).length, item.bytes, name);
    assert.equal(digest('sha512', coveredBytes(name)), item.sha512, name);
  }
  for (const [name, token] of Object.entries(vector.tokens)) {
    const bytes = base64(token.tokenDerBase64);
    assert.equal(digest('sha256', bytes), token.tokenDerSha256, name);
    const time = checkFixedToken(bytes, coveredBytes(token.covered), anchor);
    assert.equal(time.genTime, token.genTime, name);
    assert(!isBefore(latestTime(time), vector.checkpointsFirstCommittedAt), name);
  }
});

test('each listed checkpoint signature counts only with its own coverage', async context => {
  for (const item of vector.cases)
    await context.test(item.id, () => assert.deepEqual({
      previous: counts(verified.previous, item.tokens),
      current: counts(verified.current, item.tokens),
    }, item.counts));
});

test('the cases that do not count hold what their names say', () => {
  const signed = base64(log.proof.checkpointNoteBase64);
  assert.equal(digest('sha256', coveredBytes('signatureOnly')),
    verified.current.signature.signatureHash);
  assert.notEqual(contents(coveredBytes('otherKey')).publicKeyRawHex, policy.publicKeyRawHex);
  assert.deepEqual(contents(coveredBytes('otherKey')).notes,
    contents(coveredBytes('bothCheckpoints')).notes);
  const [changed] = contents(coveredBytes('sameSignatureOtherText')).notes;
  assert.notDeepEqual(changed, signed);
  assert.deepEqual(signatureHashes(changed), signatureHashes(signed));
  const [other] = contents(coveredBytes('otherSignedCheckpoint')).notes;
  assert.notDeepEqual(signatureHashes(other), signatureHashes(signed));
});

test('a checkpoint with a changed signature line does not cover the listed signature', () => {
  const [previous, changed] = contents(base64(form.covered.changedSignatureLine.bytesBase64)).notes;
  const signed = base64(log.proof.checkpointNoteBase64);
  const text = note => note.subarray(0, note.lastIndexOf('\n\n'));
  assert.deepEqual(previous, base64(policy.previousCheckpointBase64));
  assert.deepEqual(text(changed), text(signed));
  assert.notDeepEqual(signatureHashes(changed), signatureHashes(signed));
  assert.equal(counts(verified.previous, ['changedSignatureLine']), true);
  assert.equal(counts(verified.current, ['changedSignatureLine']), false);
});

test('a changed covered byte breaks the message imprint', () => {
  const changed = coveredBytes('bothCheckpoints');
  changed[changed.length - 1] ^= 1;
  assert.throws(() => checkFixedToken(base64(vector.tokens.bothBefore.tokenDerBase64),
    changed, anchor), /message imprint/);
});

test('one second more on the deadline makes the late tokens count', () => {
  assert.equal(counts(verified.previous, ['bothAtDeadline'], '2026-12-02T00:00:01Z'), true);
  assert.equal(counts(verified.current, ['bothAtDeadline'], '2026-12-02T00:00:01Z'), true);
});
