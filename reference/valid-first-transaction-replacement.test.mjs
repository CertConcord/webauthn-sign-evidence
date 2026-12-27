import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {mkdtempSync, readFileSync, rmSync, writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {freezeSyntheticOuterEvidence} from './outer-evidence.mjs';
import {freezeSyntheticLaterTimestampTarget,
  restoreSyntheticLaterTimestampRecord} from './later-timestamp.mjs';

const load = path => JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf8'));
const vector = load('../vectors/valid-first-transaction-replacement.json');
const compact = load('../vectors/optional-jws.json');
const responseFixtures = load('../vectors/optional-jws-response.json');
const outer = load('../vectors/outer-evidence.json');
const later = load('../vectors/later-timestamp.json');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const jws = Buffer.from(compact.compactAscii, 'ascii');
const log = Buffer.from(outer.unverifiedLogArtifactHex, 'hex');
const laterRequest = Buffer.from(later.laterRequestDerBase64, 'base64');
const laterResponse = Buffer.from(later.laterResponseDerBase64, 'base64');

function verifyResponse(data, request, response, mode, epoch) {
  const directory = mkdtempSync(join(tmpdir(), 'webauthn-valid-first-swap-'));
  try {
    const dataPath = join(directory, 'data.bin');
    const requestPath = join(directory, 'request.der');
    const responsePath = join(directory, 'response.der');
    const rootPath = join(directory, 'test-root.pem');
    writeFileSync(dataPath, data);
    writeFileSync(requestPath, request);
    writeFileSync(responsePath, response);
    writeFileSync(rootPath, responseFixtures.testRootPem);
    const input = mode === 'query' ? ['-queryfile', requestPath] :
      ['-data', dataPath];
    const result = spawnSync('openssl', ['ts', '-verify', ...input,
      '-in', responsePath, '-CAfile', rootPath, '-attime', String(epoch)],
    {encoding: 'utf8', timeout: 120_000});
    if (result.error) throw result.error;
    return result.status;
  } finally {
    rmSync(directory, {recursive: true, force: true, maxRetries: 10});
  }
}

test('three valid first transactions share one JWS imprint but select distinct later targets', () => {
  assert.equal(sha256(jws), vector.jwsSha256);
  assert.equal(vector.testVerificationEpochSeconds,
    responseFixtures.verificationEpochSeconds);
  assert.deepEqual(vector.transactions.map(item => item.id),
    ['original', 'nonce', 'policy']);
  for (const item of vector.transactions) {
    const request = Buffer.from(responseFixtures[item.requestFixture], 'hex');
    const response = Buffer.from(responseFixtures[item.responseFixture], 'base64');
    assert.equal(request.length, item.requestLength, item.id);
    assert.equal(sha256(request), item.requestSha256, item.id);
    assert.equal(response.length, item.responseLength, item.id);
    assert.equal(sha256(response), item.responseSha256, item.id);
    assert.equal(verifyResponse(jws, request, response, 'data',
      vector.testVerificationEpochSeconds), 0, item.id);
    assert.equal(verifyResponse(jws, request, response, 'query',
      vector.testVerificationEpochSeconds), 0, item.id);
    const frozen = freezeSyntheticOuterEvidence(jws, request)
      .withTimestampResponse(response).withUnverifiedLogArtifact(log);
    assert.equal(sha256(frozen.compactJwsBytes()), vector.jwsSha256, item.id);
    const snapshot = frozen.serializeBytes();
    assert.equal(snapshot.length, item.snapshotLength, item.id);
    assert.equal(sha256(snapshot), item.snapshotSha256, item.id);
    const retained = freezeSyntheticLaterTimestampTarget(snapshot)
      .withLaterRequestDer(laterRequest).withLaterResponseDer(laterResponse);
    const restored = restoreSyntheticLaterTimestampRecord(retained.serializeBytes());
    assert.deepEqual(restored.targetSnapshotBytes(), snapshot, item.id);
    assert.equal(restored.targetSha256(), item.snapshotSha256, item.id);
    assert.equal(verifyResponse(snapshot, laterRequest, laterResponse, 'data',
      later.testVerificationEpochSeconds) === 0,
    item.originalLaterResponseMatchesSnapshot, item.id);
  }
  assert.equal(vector.transactions[0].snapshotSha256, later.frozenOuterSnapshotSha256);
  assert.equal(new Set(vector.transactions.map(item => item.snapshotSha256)).size, 3);
  assert.deepEqual(vector.claims, {
    trustedFirstTimestampEstablished: false,
    trustedLaterTimestampEstablished: false,
    liveTsaInteroperabilityEstablished: false,
  });
});
