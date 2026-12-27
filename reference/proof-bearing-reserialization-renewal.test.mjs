import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {restoreSyntheticOuterEvidence} from './outer-evidence.mjs';
import {freezeSyntheticLaterTimestampTarget,
  restoreSyntheticLaterTimestampRecord} from './later-timestamp.mjs';
import {restoreSyntheticLogProofArtifact,
  verifySyntheticTiledLogProof} from './log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name,
  import.meta.url), 'utf8'));
const vector = load('proof-bearing-reserialization-renewal.json');
const logFixture = load('log-proof.json');
const responseFixture = load('optional-jws-response.json');
const policyFixture = load('log-test-policy.json');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const decode = text => Buffer.from(text, 'base64');
const original = decode(logFixture.newFrozenOuterSnapshotBase64);
const reserialized = decode(vector.reserializedSnapshotBase64);
const originalRequest2 = decode(logFixture.secondRequestDerBase64);
const originalResponse2 = decode(logFixture.secondResponseDerBase64);
const renewedRequest = decode(vector.renewedRequestDerBase64);
const renewedResponse = decode(vector.renewedResponseDerBase64);

function logPolicy() {
  return {
    origin: policyFixture.origin,
    keyName: policyFixture.keyName,
    keyIdHex: policyFixture.keyIdHex,
    publicKeyRawHex: policyFixture.publicKeyRawHex,
    previousCheckpointNoteBytes: decode(policyFixture.previousCheckpointBase64),
  };
}

function verifies(data, request, response, mode) {
  const directory = mkdtempSync(join(tmpdir(), 'webauthn-proof-serialize-'));
  try {
    const dataPath = join(directory, 'data.bin');
    const queryPath = join(directory, 'query.tsq');
    const responsePath = join(directory, 'response.tsr');
    const rootPath = join(directory, 'root.pem');
    writeFileSync(dataPath, data);
    writeFileSync(queryPath, request);
    writeFileSync(responsePath, response);
    writeFileSync(rootPath, responseFixture.testRootPem);
    const input = mode === 'query' ? ['-queryfile', queryPath] :
      ['-data', dataPath];
    const result = spawnSync('openssl', ['ts', '-verify', ...input,
      '-in', responsePath, '-CAfile', rootPath, '-attime',
      String(vector.testVerificationEpochSeconds)], {
      encoding: 'utf8', timeout: 120_000,
    });
    if (result.error) throw result.error;
    return result.status === 0;
  } finally {
    rmSync(directory, {recursive: true, force: true, maxRetries: 10});
  }
}

test('signed log proof survives equivalent outer reserialization while second stamp binds exact bytes', () => {
  assert.equal(original.length, vector.originalSnapshotLength);
  assert.equal(sha256(original), vector.originalSnapshotSha256);
  assert.equal(reserialized.length, vector.reserializedSnapshotLength);
  assert.equal(sha256(reserialized), vector.reserializedSnapshotSha256);
  const fields = JSON.parse(original.toString('utf8'));
  const reordered = Buffer.from(JSON.stringify({
    unverifiedLogArtifactBase64: fields.unverifiedLogArtifactBase64,
    timestampResponseDerBase64: fields.timestampResponseDerBase64,
    timestampRequestDerBase64: fields.timestampRequestDerBase64,
    compactJwsBase64: fields.compactJwsBase64,
    format: fields.format,
  }, null, 2), 'utf8');
  assert.deepEqual(reserialized, reordered);
  assert.deepEqual(JSON.parse(reserialized.toString('utf8')), fields);
  const oldOuter = restoreSyntheticOuterEvidence(original);
  const restoredOuter = restoreSyntheticOuterEvidence(reserialized);
  assert.deepEqual(restoredOuter.fingerprints(), oldOuter.fingerprints());
  assert.deepEqual(oldOuter.serializeBytes(), original);
  assert.deepEqual(restoredOuter.serializeBytes(), reserialized);
  const retainedSnapshot = restoredOuter.serializeBytes();
  assert.equal(sha256(restoredOuter.compactJwsBytes()), vector.jwsSha256);
  assert.equal(sha256(restoredOuter.unverifiedLogArtifactBytes()),
    vector.proofArtifactSha256);
  assert(verifies(restoredOuter.compactJwsBytes(),
    restoredOuter.timestampRequestDerBytes(),
    restoredOuter.timestampResponseDerBytes(), 'data'));
  assert(verifies(restoredOuter.compactJwsBytes(),
    restoredOuter.timestampRequestDerBytes(),
    restoredOuter.timestampResponseDerBytes(), 'query'));
  const checkedLog = verifySyntheticTiledLogProof(
    restoredOuter.compactJwsBytes(),
    restoreSyntheticLogProofArtifact(restoredOuter.unverifiedLogArtifactBytes()),
    logPolicy());
  assert.equal(checkedLog.leafSha256, vector.logLeafSha256);
  assert.equal(checkedLog.checkpointSha256, vector.checkpointSha256);

  assert.equal(sha256(originalRequest2), vector.originalLaterRequestSha256);
  assert.equal(sha256(originalResponse2), vector.originalLaterResponseSha256);
  assert(verifies(original, originalRequest2, originalResponse2, 'data'));
  assert(verifies(original, originalRequest2, originalResponse2, 'query'));
  assert.equal(verifies(retainedSnapshot, originalRequest2,
    originalResponse2, 'data'), false);
  const oldImprint = Buffer.from(vector.originalSnapshotSha256, 'hex');
  const offset = originalRequest2.indexOf(oldImprint);
  assert(offset >= 0);
  assert.equal(offset, originalRequest2.lastIndexOf(oldImprint));
  const expectedRequest = Buffer.from(originalRequest2);
  Buffer.from(vector.reserializedSnapshotSha256, 'hex')
    .copy(expectedRequest, offset);
  assert.deepEqual(renewedRequest, expectedRequest);
  assert.equal(sha256(renewedRequest), vector.renewedRequestSha256);
  assert.equal(sha256(renewedResponse), vector.renewedResponseSha256);
  assert(verifies(retainedSnapshot, renewedRequest, renewedResponse, 'data'));
  assert(verifies(retainedSnapshot, renewedRequest, renewedResponse, 'query'));
  assert.equal(verifies(original, renewedRequest, renewedResponse, 'data'), false);
  assert.equal(verifies(retainedSnapshot, originalRequest2,
    renewedResponse, 'query'), false);
  const changed = Buffer.from(reserialized);
  changed[changed.length - 1] ^= 1;
  assert.equal(verifies(changed, renewedRequest, renewedResponse, 'data'), false);
  assert(verifies(retainedSnapshot, renewedRequest, renewedResponse, 'data'));
  const retained = freezeSyntheticLaterTimestampTarget(retainedSnapshot)
    .withLaterRequestDer(renewedRequest).withLaterResponseDer(renewedResponse);
  const restored = restoreSyntheticLaterTimestampRecord(retained.serializeBytes());
  assert.deepEqual(restored.targetSnapshotBytes(), reserialized);
  assert.deepEqual(restored.laterRequestDerBytes(), renewedRequest);
  assert.deepEqual(restored.laterResponseDerBytes(), renewedResponse);
  assert.deepEqual(vector.claims, {
    trustedTimeEstablished: false,
    liveTsaInteroperabilityEstablished: false,
    deployedLogEstablished: false,
  });
});
