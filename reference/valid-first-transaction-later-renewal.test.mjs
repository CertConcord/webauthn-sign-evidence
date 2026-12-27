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

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name,
  import.meta.url), 'utf8'));
const vector = load('valid-first-transaction-later-renewal.json');
const first = load('valid-first-transaction-replacement.json');
const jwsFixture = load('optional-jws.json');
const responseFixture = load('optional-jws-response.json');
const logFixture = load('log-proof.json');
const policyFixture = load('log-test-policy.json');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const decode = text => Buffer.from(text, 'base64');
const jws = Buffer.from(jwsFixture.compactAscii, 'ascii');
const proofArtifact = decode(logFixture.proofArtifactBase64);
const oldSnapshot = decode(logFixture.newFrozenOuterSnapshotBase64);
const oldRequest = decode(logFixture.secondRequestDerBase64);
const oldResponse = decode(logFixture.secondResponseDerBase64);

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
  const directory = mkdtempSync(join(tmpdir(), 'webauthn-renew-later-'));
  try {
    const dataPath = join(directory, 'data.bin');
    const requestPath = join(directory, 'request.der');
    const responsePath = join(directory, 'response.der');
    const rootPath = join(directory, 'root.pem');
    writeFileSync(dataPath, data);
    writeFileSync(requestPath, request);
    writeFileSync(responsePath, response);
    writeFileSync(rootPath, responseFixture.testRootPem);
    const input = mode === 'query' ? ['-queryfile', requestPath] :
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

test('renewed second transactions verify only against their exact proof-bearing snapshots', () => {
  assert.equal(sha256(jws), vector.jwsSha256);
  assert.equal(sha256(proofArtifact), vector.proofArtifactSha256);
  assert.equal(sha256(oldSnapshot), vector.originalSnapshotSha256);
  assert.equal(sha256(oldRequest), vector.originalLaterRequestSha256);
  assert.equal(sha256(oldResponse), vector.originalLaterResponseSha256);
  assert.equal(vector.originalSnapshotSha256,
    logFixture.newFrozenOuterSnapshotSha256);
  assert(verifies(oldSnapshot, oldRequest, oldResponse, 'data'));
  assert(verifies(oldSnapshot, oldRequest, oldResponse, 'query'));
  assert.deepEqual(vector.pairs.map(item => item.id), ['nonce', 'policy']);

  const oldImprint = Buffer.from(vector.originalSnapshotSha256, 'hex');
  const imprintOffset = oldRequest.indexOf(oldImprint);
  assert(imprintOffset >= 0);
  assert.equal(oldRequest.lastIndexOf(oldImprint), imprintOffset);
  const renewed = [];
  for (const item of vector.pairs) {
    const firstPair = first.transactions.find(value => value.id === item.id);
    assert(firstPair);
    const request1 = Buffer.from(responseFixture[firstPair.requestFixture], 'hex');
    const response1 = decode(responseFixture[firstPair.responseFixture]);
    assert(verifies(jws, request1, response1, 'data'));
    assert(verifies(jws, request1, response1, 'query'));
    const snapshot = freezeSyntheticOuterEvidence(jws, request1)
      .withTimestampResponse(response1).withUnverifiedLogArtifact(proofArtifact)
      .serializeBytes();
    assert.equal(snapshot.length, item.snapshotLength, item.id);
    assert.equal(sha256(snapshot), item.snapshotSha256, item.id);
    const restoredOuter = restoreSyntheticOuterEvidence(snapshot);
    assert.deepEqual(restoredOuter.compactJwsBytes(), jws, item.id);
    assert.deepEqual(restoredOuter.unverifiedLogArtifactBytes(),
      proofArtifact, item.id);
    const checkedLog = verifySyntheticTiledLogProof(
      restoredOuter.compactJwsBytes(),
      restoreSyntheticLogProofArtifact(restoredOuter.unverifiedLogArtifactBytes()),
      logPolicy());
    assert.equal(checkedLog.leafSha256, vector.logLeafSha256, item.id);
    assert.equal(checkedLog.checkpointSha256,
      vector.checkpointSha256, item.id);
    const request2 = decode(item.laterRequestDerBase64);
    const response2 = decode(item.laterResponseDerBase64);
    assert.equal(sha256(request2), item.laterRequestSha256, item.id);
    assert.equal(sha256(response2), item.laterResponseSha256, item.id);
    const expectedRequest = Buffer.from(oldRequest);
    Buffer.from(item.snapshotSha256, 'hex').copy(expectedRequest, imprintOffset);
    assert.deepEqual(request2, expectedRequest, item.id);
    assert(verifies(snapshot, request2, response2, 'data'));
    assert(verifies(snapshot, request2, response2, 'query'));
    assert.equal(verifies(snapshot, request2, oldResponse, 'data'), false);
    assert.equal(verifies(oldSnapshot, request2, response2, 'data'), false);
    assert.equal(verifies(snapshot, oldRequest, response2, 'query'), false);
    assert.equal(verifies(snapshot, request2, oldResponse, 'query'), false);
    renewed.push({snapshot, request: request2, response: response2});
    const changed = Buffer.from(snapshot);
    changed[changed.length - 1] ^= 1;
    assert.equal(verifies(changed, request2, response2, 'data'), false);
    assert(verifies(snapshot, request2, response2, 'data'));
    const retained = freezeSyntheticLaterTimestampTarget(snapshot)
      .withLaterRequestDer(request2).withLaterResponseDer(response2);
    const restored = restoreSyntheticLaterTimestampRecord(retained.serializeBytes());
    assert.deepEqual(restored.targetSnapshotBytes(), snapshot, item.id);
    assert.deepEqual(restored.laterRequestDerBytes(), request2, item.id);
    assert.deepEqual(restored.laterResponseDerBytes(), response2, item.id);
  }
  for (let index = 0; index < renewed.length; index++) {
    const target = renewed[index];
    const other = renewed[1 - index];
    assert.equal(verifies(target.snapshot, target.request,
      other.response, 'data'), false);
    assert.equal(verifies(target.snapshot, target.request,
      other.response, 'query'), false);
  }
  assert.deepEqual(vector.claims, {
    trustedTimeEstablished: false,
    liveTsaInteroperabilityEstablished: false,
    deployedLogEstablished: false,
  });
});
