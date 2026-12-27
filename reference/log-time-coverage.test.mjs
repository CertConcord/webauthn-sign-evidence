import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {readOperationRecord} from './covered-record.mjs';
import {inspectSyntheticOperation} from './evidence.mjs';
import {afterKeyEnd, evidenceBytes, keyEnd} from './log-key-end.mjs';
import {restoreSyntheticLogProofArtifact, syntheticJwsLogEntry, syntheticRecordLogEntry,
  verifySyntheticRecordLogProof, verifySyntheticTiledLogProof} from './log-proof.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const load = name => JSON.parse(read(name));
const vector = load('log-time-coverage.json');
const ruleOrder = load('caller-rule-order.json');
const recordForm = load('covered-record-form.json');
const operation = read('operation-evidence.json');
const jws = load('optional-jws.json');
const external = load('log-test-policy.json');
const base64 = value => Buffer.from(value, 'base64');
const sha256 = value => createHash('sha256').update(value).digest('hex');
const micros = text => BigInt(Date.parse(text)) * 1000n;

const noPolicy = {requireAttestation: false, requireUserPresence: false,
  requireUserVerification: false, requireAssociatedWebAuthnResult: false};
const [listedOperation] =
  inspectSyntheticOperation(JSON.parse(operation), noPolicy).classicalSignatures;
assert(verify(null, Buffer.from(jws.signingInputAscii, 'ascii'),
  createPublicKey({key: Buffer.from(jws.publicKeySpkiDerHex, 'hex'), format: 'der', type: 'spki'}),
  Buffer.from(jws.signatureHex, 'hex')));
const {keyGeneration, signingOperation} = JSON.parse(operation);
// The two classical signatures that the caller has verified, with their key and signed content.
const signatures = {
  operation: {signatureHash: listedOperation.signatureHash,
    keyHex: keyGeneration.cosePublicKeyHex, contentHex: signingOperation.tbsHex},
  jws: {signatureHash: sha256(Buffer.from(jws.signatureHex, 'hex')),
    keyHex: jws.publicKeySpkiDerHex,
    contentHex: Buffer.from(jws.signingInputAscii, 'ascii').toString('hex')},
};

function coveredBytes(name) {
  if (name === 'operation') return operation;
  if (name === 'jws') return Buffer.from(jws.compactAscii, 'ascii');
  return base64((vector.covered[name] ?? ruleOrder.covered[name]).bytesBase64);
}

// The proof of a case with the log policy that verifies it.
// previousCheckpoint names another one in log-proof.json for the Ed25519 log.
function input(name, verificationTime = vector.verificationTime, previousCheckpoint) {
  if (name === 'log-proof.json') return {covered: 'jws',
    proof: restoreSyntheticLogProofArtifact(base64(load(name).proofArtifactBase64)),
    policy: {signatureScheme: 'ed25519-external', origin: external.origin,
      keyName: external.keyName, keyIdHex: external.keyIdHex,
      publicKeyRawHex: external.publicKeyRawHex,
      previousCheckpointNoteBytes: base64(previousCheckpoint ? load(name)[previousCheckpoint] :
        external.previousCheckpointBase64)}};
  const item = vector.proofs[name] ?? ruleOrder.proofs[name];
  return {covered: item.covered,
    proof: {entryIndex: item.entryIndex, checkpointNoteBytes: base64(item.checkpointNoteBase64),
      entryBundleBytes: base64(item.entryBundleBase64),
      levelZeroTileBytes: base64(item.levelZeroTileBase64),
      inclusionPathHex: item.inclusionPathHex, consistencyPathHex: item.consistencyPathHex},
    policy: {signatureScheme: 'ml-dsa-87', origin: vector.origin, keyName: vector.origin,
      ...vector.keys.log, at: Date.parse(verificationTime) / 1000,
      previousCheckpointNoteBytes: base64(item.previousCheckpointBase64)}};
}

// What the covered bytes hold. A compact JWS holds its signing input and its signature.
function contents(name, bytes) {
  if (name === 'signatureOnly') return {signature: bytes};
  if (name === 'jws') {
    const [header, payload, signature] = bytes.toString('ascii').split('.');
    return {signature: Buffer.from(signature, 'base64url'),
      contentHex: Buffer.from(`${header}.${payload}`, 'ascii').toString('hex')};
  }
  const {signature, publicKey, content} = readOperationRecord(bytes);
  return {signature, keyHex: publicKey.toString('hex'), contentHex: content.toString('hex')};
}

// The covered bytes must hold the listed signature, its public key and the signed content.
// A record with another form holds nothing.
function holds(name, {signatureHash, keyHex, contentHex}, bytes = coveredBytes(name)) {
  let found;
  try {
    found = contents(name, bytes);
  } catch {
    return false;
  }
  return sha256(found.signature) === signatureHash && found.keyHex === keyHex &&
    found.contentHex === contentHex;
}

const verifierOf = covered =>
  covered === 'jws' ? verifySyntheticTiledLogProof : verifySyntheticRecordLogProof;

// Example caller. timeSource is its own configuration for one log key. It has accepted the
// clock of that log, and it alone can know whether the operator is independent. The caller
// reports to checked, if given, the key, note and time that decided.
function coverage(proofName, timeSource, verificationTime, checked, previousCheckpoint) {
  const {covered, proof, policy} = input(proofName, verificationTime, previousCheckpoint);
  if (timeSource === null || timeSource.publicKeyRawHex !== policy.publicKeyRawHex)
    return 'not-a-time-source';
  if (timeSource.operatorIndependent !== true) return 'operator-not-independent';
  if (policy.signatureScheme !== 'ml-dsa-87') return 'not-ml-dsa-87';
  if (timeSource.accuracyMicros === undefined) return 'accuracy-not-configured';
  if (timeSource.accuracyMicros < 1000000) return 'accuracy-below-one-second';
  let result;
  try {
    result = verifierOf(covered)(coveredBytes(covered), proof, policy);
  } catch {
    return 'proof-refused';
  }
  if (!holds(covered, signatures[covered] ?? signatures.operation)) return 'content-not-covered';
  // The time of the previous checkpoint belongs only to entries of its own tree.
  const inPrevious = result.index < result.previousSize;
  const time = inPrevious ? result.previousCheckpointTimestamp : result.checkpointTimestamp;
  checked?.({publicKeyRawHex: policy.publicKeyRawHex, time: BigInt(time) * 1000000n,
    note: inPrevious ? policy.previousCheckpointNoteBytes : proof.checkpointNoteBytes});
  const latest = BigInt(time) * 1000000n + BigInt(timeSource.accuracyMicros);
  return latest < micros(vector.classicalDeadline) ? 'counts' : 'not-before-the-deadline';
}
const configured = source => source && {...source,
  publicKeyRawHex: (vector.keys[source.key] ?? external).publicKeyRawHex};

// Example caller with a validation time. trustedUntil in timeSource is the configuration of
// the relying party for the end of its trust in the log key. No token makes good a failed
// condition above.
function coverageAt(proofName, timeSource, validationTime, evidence) {
  let decided;
  const result = coverage(proofName, timeSource, validationTime, value => { decided = value; });
  if (result !== 'counts') return [result];
  return afterKeyEnd(decided, timeSource.trustedUntil, validationTime, evidence);
}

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
