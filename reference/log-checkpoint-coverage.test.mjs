import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {readCheckpointRecord} from './covered-record.mjs';
import {checkFixedToken, isBefore, latestTime, withinValidity} from './fixed-timestamp-token.mjs';
import {restoreSyntheticLogProofArtifact, verifySyntheticTiledLogProof} from './log-proof.mjs';
import {chainInput, revocationInput, tokenChain} from './token-chain.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('log-checkpoint-coverage.json');
const form = load('timestamp-token-form.json');
const timed = load('classical-evidence-at-a-validation-time.json');
const revoked = load('timestamp-certificate-revoked.json');
const ruleOrder = load('caller-rule-order.json');
const recordForm = load('covered-record-form.json');
const boundaries = load('record-form-boundaries.json');
const validity = load('timestamp-certificate-validity.json');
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
  for (const reader of [readCheckpointRecord, value =>
    ({notes: [Buffer.from(restoreSyntheticLogProofArtifact(value).checkpointNoteBytes)]})])
    try {
      return reader(bytes);
    } catch {
      // The bytes do not have this form.
    }
  return {notes: []};
}

// The token, its covered bytes and its root. Some tokens come from other vectors.
function named(name) {
  if (name === 'changedSignatureLine') return {token: form.changedSignatureLine,
    bytes: base64(form.covered[name].bytesBase64), root: base64(form.trustAnchorDerBase64)};
  if (Object.hasOwn(boundaries.tokens, name)) return {token: boundaries.tokens[name],
    bytes: base64(boundaries.recordsBase64[name]), root: base64(boundaries.rootsDerBase64.root)};
  const formed = recordForm.checkpoints.find(({id}) => id === name);
  if (formed) return {token: formed.token, bytes: base64(formed.recordBase64),
    root: base64(recordForm.trustAnchorDerBase64)};
  const other = validity.otherTokens.find(({id}) => id === name);
  const token = other?.token ?? vector.tokens[name];
  return {token, bytes: coveredBytes(token.covered),
    root: other ? base64(validity.certificates[other.certificates].rootDerBase64) : anchor};
}

// Example caller. Each listed signature needs its own coverage: a token created
// before the deadline and in the validity period of its certificates, whose covered
// bytes hold the log key and the whole checkpoint that the verifier read. The whole
// checkpoint includes the signature.
function counts({noteSha256}, tokens, deadline = vector.classicalDeadline) {
  return tokens.some(name => {
    const {token, bytes, root} = named(name);
    const time = checkFixedToken(base64(token.tokenDerBase64), bytes, root);
    const {publicKeyRawHex, notes} = contents(bytes);
    return isBefore(latestTime(time), deadline) && withinValidity(time) &&
      publicKeyRawHex === policy.publicKeyRawHex &&
      notes.some(note => digest('sha256', note) === noteSha256);
  });
}

test('a checkpoint record without notes covers no checkpoint signature', () => {
  const items = boundaries.callers.filter(({caller}) => caller === 'checkpoints');
  assert.equal(items.length, 2);
  for (const {id, evidence, expected} of items)
    assert.deepEqual({previous: counts(verified.previous, [evidence.record]),
      current: counts(verified.current, [evidence.record])}, expected, id);
});

// Example caller with a validation time, for one listed signature and the chain of tokens
// that the caller gives for it. The two signatures can have the same chain or one each.
function countsAt({noteSha256}, evidence, validationTime) {
  if (evidence === undefined) return 'no-coverage';
  let held;
  try {
    held = readCheckpointRecord(evidence.record);
  } catch {
    return 'checkpoint-record';
  }
  if (held.publicKeyRawHex !== policy.publicKeyRawHex) return 'log-key-not-covered';
  if (!held.notes.some(note => digest('sha256', note) === noteSha256)) return 'checkpoint-not-covered';
  return tokenChain({...evidence, deadline: timed.checkpointDeadline, validationTime}).result;
}

test('each checkpoint signature counts at a validation time through its own chain', async context => {
  const named = Object.fromEntries(Object.keys(vector.covered).map(name => [name, coveredBytes(name)]));
  assert.equal(timed.checkpointDeadline, vector.classicalDeadline);
  for (const {id, validationTime, expected, ...evidence} of timed.checkpoints)
    await context.test(id, () => assert.deepEqual(
      Object.fromEntries(['previous', 'current'].map(name => [name,
        countsAt(verified[name], chainInput(timed, evidence[name], named), validationTime)])), expected));
});

test('a revoked certificate decides only on the checkpoint signature of its chain', async context => {
  const named = Object.fromEntries(Object.keys(vector.covered).map(name => [name, coveredBytes(name)]));
  for (const {id, validationTime, expected, revocations, ...evidence} of revoked.checkpoints)
    await context.test(id, () => assert.deepEqual(
      Object.fromEntries(['previous', 'current'].map(name => [name, countsAt(verified[name],
        {...chainInput(revoked, evidence[name], named), revocations: revocationInput(revoked, revocations)},
        validationTime)])), expected));
});

test('the first rule that fails gives the result of a checkpoint signature', async context => {
  const named = {signatureOnly: coveredBytes('signatureOnly')};
  for (const {id, validationTime, evidence, expected} of ruleOrder.checkpoints)
    await context.test(id, () => assert.deepEqual(Object.values(verified).map(signature =>
      countsAt(signature, chainInput(ruleOrder, evidence, named), validationTime)), [expected, expected]));
});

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

test('a token dated before its certificate covers no checkpoint', () => {
  const {token} = named('checkpoints-from-the-deadline');
  assert.deepEqual([token.covered, token.genTime],
    [vector.tokens.bothBefore.covered, vector.tokens.bothBefore.genTime]);
  assert.equal(counts(verified.previous, ['checkpoints-from-the-deadline']), false);
  assert.equal(counts(verified.current, ['checkpoints-from-the-deadline']), false);
});

test('only a record that all JSON parsers read alike covers the checkpoints', async context => {
  for (const {id, expected} of recordForm.checkpoints)
    await context.test(id, () => {
      const covers = expected === 'covers';
      assert.deepEqual([verified.previous, verified.current].map(item => counts(item, [id])),
        [covers, covers]);
    });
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
