import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {freezeSyntheticOuterEvidence, restoreSyntheticOuterEvidence} from './outer-evidence.mjs';
import {freezeSyntheticLaterTimestampTarget,
  restoreSyntheticLaterTimestampRecord} from './later-timestamp.mjs';
import {restoreSyntheticLogProofArtifact,
  verifySyntheticTiledLogProof} from './log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('valid-signed-log-proof-replacement.json');
const log = load('log-proof.json');
const jwsFixture = load('optional-jws.json');
const responseFixture = load('optional-jws-response.json');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const decode = value => Buffer.from(value, 'base64');
const jws = Buffer.from(jwsFixture.compactAscii, 'ascii');
const request1 = Buffer.from(jwsFixture.timestampRequestDerHex, 'hex');
const response1 = decode(responseFixture.positiveResponseDerBase64);
const originalProof = decode(log.proofArtifactBase64);
const alternateProof = decode(vector.alternateProofArtifactBase64);
const originalSnapshot = decode(log.newFrozenOuterSnapshotBase64);
const alternateSnapshot = decode(vector.alternateSnapshotBase64);
const oldRequest = decode(log.secondRequestDerBase64);
const oldResponse = decode(log.secondResponseDerBase64);
const newRequest = decode(vector.alternateLaterRequestDerBase64);
const newResponse = decode(vector.alternateLaterResponseDerBase64);

function verifyTimestamp(data, request, response, mode) {
  const directory = mkdtempSync(join(tmpdir(), 'webauthn-valid-log-replace-'));
  try {
    const dataPath = join(directory, 'data.bin');
    const queryPath = join(directory, 'query.tsq');
    const responsePath = join(directory, 'response.tsr');
    const rootPath = join(directory, 'root.pem');
    writeFileSync(dataPath, data);
    writeFileSync(queryPath, request);
    writeFileSync(responsePath, response);
    writeFileSync(rootPath, responseFixture.testRootPem);
    const input = mode === 'query' ? ['-queryfile', queryPath] : ['-data', dataPath];
    const result = spawnSync('openssl', ['ts', '-verify', ...input,
      '-in', responsePath, '-CAfile', rootPath, '-attime',
      String(vector.fixedVerificationEpochSeconds)], {
      encoding: 'utf8', timeout: 120_000,
    });
    if (result.error) throw result.error;
    return result.status === 0;
  } finally {
    rmSync(directory, {recursive: true, force: true, maxRetries: 10});
  }
}

test('valid alternative signed log proof requires a fresh exact outer imprint', () => {
  assert.equal(sha(jws), vector.jwsSha256);
  assert.equal(sha(originalProof), vector.originalProofArtifactSha256);
  assert.equal(sha(alternateProof), vector.alternateProofArtifactSha256);
  const firstProofFields = JSON.parse(originalProof.toString('utf8'));
  const alternateProofFields = JSON.parse(alternateProof.toString('utf8'));
  assert.deepEqual({...alternateProofFields,
    checkpointNoteBase64: firstProofFields.checkpointNoteBase64}, firstProofFields);
  assert.equal(alternateProofFields.checkpointNoteBase64,
    log.alternateCurrentCheckpointBase64);
  for (const [first, second] of [
    [firstProofFields.checkpointNoteBase64,
      alternateProofFields.checkpointNoteBase64],
    [vector.originalPreviousCheckpointBase64,
      vector.alternatePreviousCheckpointBase64],
  ]) {
    const firstLines = decode(first).toString('utf8').split('\n');
    const secondLines = decode(second).toString('utf8').split('\n');
    assert.deepEqual(firstLines.slice(0, -2), secondLines.slice(0, -2));
    const firstSignature = Buffer.from(firstLines.at(-2).split(' ').at(-1), 'base64');
    const secondSignature = Buffer.from(secondLines.at(-2).split(' ').at(-1), 'base64');
    assert.equal(firstSignature.length, 68);
    assert.equal(secondSignature.length, 68);
    assert.deepEqual(firstSignature.subarray(0, 4),
      Buffer.from(vector.originalKeyIdHex, 'hex'));
    assert.deepEqual(secondSignature.subarray(0, 4),
      Buffer.from(vector.alternateKeyIdHex, 'hex'));
    assert.deepEqual(firstSignature.subarray(4), secondSignature.subarray(4));
  }

  const shared = {
    origin: vector.logOrigin, keyName: vector.logKeyName,
    publicKeyRawHex: vector.logPublicKeyRawHex,
  };
  const originalPolicy = {...shared, keyIdHex: vector.originalKeyIdHex,
    previousCheckpointNoteBytes: decode(vector.originalPreviousCheckpointBase64)};
  const alternatePolicy = {...shared, keyIdHex: vector.alternateKeyIdHex,
    previousCheckpointNoteBytes: decode(vector.alternatePreviousCheckpointBase64)};
  const originalChecked = verifySyntheticTiledLogProof(jws,
    restoreSyntheticLogProofArtifact(originalProof), originalPolicy);
  const alternateChecked = verifySyntheticTiledLogProof(jws,
    restoreSyntheticLogProofArtifact(alternateProof), alternatePolicy);
  assert.equal(originalChecked.checkpointSha256, vector.originalCheckpointSha256);
  assert.equal(alternateChecked.checkpointSha256, vector.alternateCheckpointSha256);
  for (const checked of [originalChecked, alternateChecked]) {
    assert.equal(checked.leafSha256, vector.commonLeafSha256);
    assert.equal(checked.index, vector.entryIndex);
    assert.equal(checked.previousSize, vector.previousSize);
    assert.equal(checked.currentSize, vector.currentSize);
  }
  assert.throws(() => verifySyntheticTiledLogProof(jws,
    restoreSyntheticLogProofArtifact(alternateProof), originalPolicy),
  /No trusted checkpoint signature/);
  assert.throws(() => verifySyntheticTiledLogProof(jws,
    restoreSyntheticLogProofArtifact(originalProof), alternatePolicy),
  /No trusted checkpoint signature/);

  const made = freezeSyntheticOuterEvidence(jws, request1)
    .withTimestampResponse(response1).withUnverifiedLogArtifact(alternateProof);
  assert.deepEqual(made.serializeBytes(), alternateSnapshot);
  assert.equal(originalSnapshot.length, vector.originalSnapshotLength);
  assert.equal(sha(originalSnapshot), vector.originalSnapshotSha256);
  assert.equal(alternateSnapshot.length, vector.alternateSnapshotLength);
  assert.equal(sha(alternateSnapshot), vector.alternateSnapshotSha256);
  const originalFields = JSON.parse(originalSnapshot.toString('utf8'));
  const alternateFields = JSON.parse(alternateSnapshot.toString('utf8'));
  assert.deepEqual({...alternateFields,
    unverifiedLogArtifactBase64: originalFields.unverifiedLogArtifactBase64},
  originalFields);
  const restored = restoreSyntheticOuterEvidence(alternateSnapshot);
  assert.deepEqual(restored.serializeBytes(), alternateSnapshot);
  assert.deepEqual(restored.compactJwsBytes(), jws);
  assert.deepEqual(restored.timestampRequestDerBytes(), request1);
  assert.deepEqual(restored.timestampResponseDerBytes(), response1);
  assert.deepEqual(restored.unverifiedLogArtifactBytes(), alternateProof);
  assert(verifyTimestamp(jws, request1, response1, 'data'));
  assert(verifyTimestamp(jws, request1, response1, 'query'));

  assert.equal(sha(oldRequest), vector.originalLaterRequestSha256);
  assert.equal(sha(oldResponse), vector.originalLaterResponseSha256);
  assert.equal(sha(newRequest), vector.alternateLaterRequestSha256);
  assert.equal(sha(newResponse), vector.alternateLaterResponseSha256);
  const oldImprint = Buffer.from(vector.originalSnapshotSha256, 'hex');
  const offset = oldRequest.indexOf(oldImprint);
  assert(offset >= 0);
  assert.equal(oldRequest.lastIndexOf(oldImprint), offset);
  const expectedRequest = Buffer.from(oldRequest);
  Buffer.from(vector.alternateSnapshotSha256, 'hex').copy(expectedRequest, offset);
  assert.deepEqual(newRequest, expectedRequest);
  assert(verifyTimestamp(originalSnapshot, oldRequest, oldResponse, 'data'));
  assert(verifyTimestamp(originalSnapshot, oldRequest, oldResponse, 'query'));
  assert.equal(verifyTimestamp(alternateSnapshot, oldRequest,
    oldResponse, 'data'), false);
  assert.equal(verifyTimestamp(alternateSnapshot, newRequest,
    oldResponse, 'query'), false);
  assert(verifyTimestamp(alternateSnapshot, newRequest, newResponse, 'data'));
  assert(verifyTimestamp(alternateSnapshot, newRequest, newResponse, 'query'));
  assert.equal(verifyTimestamp(originalSnapshot, newRequest,
    newResponse, 'data'), false);
  assert.equal(verifyTimestamp(alternateSnapshot, oldRequest,
    newResponse, 'query'), false);
  const changed = Buffer.from(alternateSnapshot);
  changed[changed.length - 1] ^= 1;
  assert.equal(verifyTimestamp(changed, newRequest, newResponse, 'data'), false);
  assert(verifyTimestamp(alternateSnapshot, newRequest, newResponse, 'data'));

  const later = freezeSyntheticLaterTimestampTarget(restored.serializeBytes())
    .withLaterRequestDer(newRequest).withLaterResponseDer(newResponse);
  const recovered = restoreSyntheticLaterTimestampRecord(later.serializeBytes());
  assert.deepEqual(recovered.targetSnapshotBytes(), alternateSnapshot);
  assert.deepEqual(recovered.laterRequestDerBytes(), newRequest);
  assert.deepEqual(recovered.laterResponseDerBytes(), newResponse);
  assert.equal(vector.claims.deployedLogEstablished, false);
  assert.equal(vector.claims.trustedLogKeyEstablished, false);
  assert.equal(vector.claims.trustedTsaTimeEstablished, false);
});
