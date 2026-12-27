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
import {restoreSyntheticLogProofArtifact, syntheticJwsLogEntry,
  verifySyntheticTiledLogProof} from './log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name,
  import.meta.url), 'utf8'));
const vector = load('valid-first-transaction-log-proof.json');
const first = load('valid-first-transaction-replacement.json');
const jwsFixture = load('optional-jws.json');
const responseFixture = load('optional-jws-response.json');
const logFixture = load('log-proof.json');
const policyFixture = load('log-test-policy.json');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const decode = text => Buffer.from(text, 'base64');
const jws = Buffer.from(jwsFixture.compactAscii, 'ascii');
const proofArtifact = decode(logFixture.proofArtifactBase64);
const laterRequest = decode(logFixture.secondRequestDerBase64);
const laterResponse = decode(logFixture.secondResponseDerBase64);

function policy() {
  return {
    origin: policyFixture.origin,
    keyName: policyFixture.keyName,
    keyIdHex: policyFixture.keyIdHex,
    publicKeyRawHex: policyFixture.publicKeyRawHex,
    previousCheckpointNoteBytes: decode(policyFixture.previousCheckpointBase64),
  };
}

function laterResponseMatches(data, mode) {
  const directory = mkdtempSync(join(tmpdir(), 'webauthn-first-log-'));
  try {
    const dataPath = join(directory, 'data.bin');
    const requestPath = join(directory, 'request.der');
    const responsePath = join(directory, 'response.der');
    const rootPath = join(directory, 'root.pem');
    writeFileSync(dataPath, data);
    writeFileSync(requestPath, laterRequest);
    writeFileSync(responsePath, laterResponse);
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

test('signed JWS log proof survives first transaction replacement while later response stays snapshot-bound', () => {
  assert.equal(sha256(jws), vector.jwsSha256);
  assert.equal(vector.jwsSha256, first.jwsSha256);
  assert.equal(sha256(proofArtifact), vector.proofArtifactSha256);
  assert.equal(syntheticJwsLogEntry(jws).toString('hex'), vector.logEntryHex);
  assert.equal(sha256(Buffer.from(vector.logEntryHex, 'hex')),
    vector.logEntrySha256);
  assert.equal(sha256(laterRequest), vector.laterRequestSha256);
  assert.equal(sha256(laterResponse), vector.laterResponseSha256);
  assert.equal(vector.testVerificationEpochSeconds,
    logFixture.fixedVerificationEpochSeconds);
  assert.deepEqual(vector.transactions.map(item => item.id),
    ['original', 'nonce', 'policy']);
  assert(laterResponseMatches(decode(logFixture.newFrozenOuterSnapshotBase64),
    'query'));

  for (const item of vector.transactions) {
    const prior = first.transactions.find(value => value.id === item.id);
    assert(prior);
    assert.equal(item.requestFixture, prior.requestFixture);
    assert.equal(item.responseFixture, prior.responseFixture);
    const request = Buffer.from(responseFixture[item.requestFixture], 'hex');
    const response = decode(responseFixture[item.responseFixture]);
    assert.equal(sha256(request), prior.requestSha256);
    assert.equal(sha256(response), prior.responseSha256);
    const snapshot = freezeSyntheticOuterEvidence(jws, request)
      .withTimestampResponse(response).withUnverifiedLogArtifact(proofArtifact)
      .serializeBytes();
    assert.equal(snapshot.length, item.snapshotLength, item.id);
    assert.equal(sha256(snapshot), item.snapshotSha256, item.id);
    const restoredOuter = restoreSyntheticOuterEvidence(snapshot);
    assert.deepEqual(restoredOuter.compactJwsBytes(), jws, item.id);
    assert.deepEqual(restoredOuter.unverifiedLogArtifactBytes(),
      proofArtifact, item.id);
    const checked = verifySyntheticTiledLogProof(
      restoredOuter.compactJwsBytes(),
      restoreSyntheticLogProofArtifact(restoredOuter.unverifiedLogArtifactBytes()),
      policy());
    assert.equal(checked.leafSha256, vector.logLeafSha256, item.id);
    assert.equal(checked.checkpointSha256, vector.checkpointSha256, item.id);
    const retained = freezeSyntheticLaterTimestampTarget(snapshot)
      .withLaterRequestDer(laterRequest).withLaterResponseDer(laterResponse);
    const restoredLater = restoreSyntheticLaterTimestampRecord(retained.serializeBytes());
    assert.deepEqual(restoredLater.targetSnapshotBytes(), snapshot, item.id);
    assert.equal(laterResponseMatches(restoredLater.targetSnapshotBytes(), 'data'),
      item.originalLaterResponseMatchesSnapshot, item.id);
  }
  assert.equal(vector.transactions[0].snapshotSha256,
    logFixture.newFrozenOuterSnapshotSha256);
  assert.equal(new Set(vector.transactions.map(item => item.snapshotSha256)).size, 3);
  const changedJws = Buffer.from(jws);
  changedJws[changedJws.length - 1] ^= 1;
  assert.throws(() => verifySyntheticTiledLogProof(changedJws,
    restoreSyntheticLogProofArtifact(proofArtifact), policy()),
  /Logged entry differs/);
  assert.deepEqual(vector.claims, {
    deployedLog: false,
    trustedLogKeyEstablished: false,
    trustedTsaTimeEstablished: false,
    liveTsaInteroperabilityEstablished: false,
  });
});
