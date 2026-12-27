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

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('same-log-append-renewal.json');
const old = load('log-proof.json');
const policyFixture = load('log-test-policy.json');
const jwsFixture = load('optional-jws.json');
const firstFixture = load('optional-jws-response.json');
const decode = value => Buffer.from(value, 'base64');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const hash = bytes => createHash('sha256').update(bytes).digest();
const leaf = bytes => hash(Buffer.concat([Buffer.from([0]), bytes]));
const node = (left, right) => hash(Buffer.concat([Buffer.from([1]), left, right]));
const split = count => { let size = 1; while (size * 2 < count) size *= 2; return size; };
const root = leaves => leaves.length === 1 ? leaves[0] :
  node(root(leaves.slice(0, split(leaves.length))),
    root(leaves.slice(split(leaves.length))));
const inclusion = (index, leaves) => {
  if (leaves.length === 1) return [];
  const size = split(leaves.length);
  return index < size ?
    [...inclusion(index, leaves.slice(0, size)), root(leaves.slice(size))] :
    [...inclusion(index - size, leaves.slice(size)), root(leaves.slice(0, size))];
};
const consistency = (count, leaves, known = true) => {
  if (count === leaves.length) return known ? [] : [root(leaves)];
  const size = split(leaves.length);
  return count <= size ?
    [...consistency(count, leaves.slice(0, size), known), root(leaves.slice(size))] :
    [...consistency(count - size, leaves.slice(size), false), root(leaves.slice(0, size))];
};
const entries = bytes => {
  const result = [];
  for (let offset = 0; offset < bytes.length;) {
    assert(offset + 2 <= bytes.length);
    const size = bytes.readUInt16BE(offset);
    offset += 2;
    assert(offset + size <= bytes.length);
    result.push(bytes.subarray(offset, offset + size));
    offset += size;
  }
  return result;
};

const jws = Buffer.from(jwsFixture.compactAscii, 'ascii');
const firstRequest = Buffer.from(jwsFixture.timestampRequestDerHex, 'hex');
const firstResponse = decode(firstFixture.positiveResponseDerBase64);
const oldProof = decode(old.proofArtifactBase64);
const newProof = decode(vector.appendedProofArtifactBase64);
const oldSnapshot = decode(old.newFrozenOuterSnapshotBase64);
const newSnapshot = decode(vector.appendedSnapshotBase64);
const oldRequest = decode(old.secondRequestDerBase64);
const oldResponse = decode(old.secondResponseDerBase64);
const newRequest = decode(vector.appendedLaterRequestDerBase64);
const newResponse = decode(vector.appendedLaterResponseDerBase64);

function verifyTimestamp(data, request, response, mode) {
  const directory = mkdtempSync(join(tmpdir(), 'webauthn-same-log-append-'));
  try {
    const dataPath = join(directory, 'data.bin');
    const requestPath = join(directory, 'request.der');
    const responsePath = join(directory, 'response.der');
    const rootPath = join(directory, 'root.pem');
    writeFileSync(dataPath, data);
    writeFileSync(requestPath, request);
    writeFileSync(responsePath, response);
    writeFileSync(rootPath, firstFixture.testRootPem);
    const target = mode === 'query' ? ['-queryfile', requestPath] : ['-data', dataPath];
    const result = spawnSync('openssl', ['ts', '-verify', ...target, '-in', responsePath,
      '-CAfile', rootPath, '-attime', String(vector.fixedVerificationEpochSeconds)], {
      encoding: 'utf8', timeout: 120_000,
    });
    if (result.error) throw result.error;
    return result.status === 0;
  } finally {
    rmSync(directory, {recursive: true, force: true, maxRetries: 10});
  }
}

test('same signed log extends five entries to seven while preserving the JWS leaf', () => {
  assert.equal(sha(jws), vector.jwsSha256);
  assert.equal(sha(oldProof), vector.originalProofArtifactSha256);
  assert.equal(sha(newProof), vector.appendedProofArtifactSha256);
  const oldFields = JSON.parse(oldProof.toString('utf8'));
  const newFields = JSON.parse(newProof.toString('utf8'));
  const oldEntries = entries(decode(oldFields.entryBundleBase64));
  const newEntries = entries(decode(newFields.entryBundleBase64));
  assert.equal(oldEntries.length, 5);
  assert.equal(newEntries.length, 7);
  assert.deepEqual(newEntries.slice(0, 5), oldEntries);
  assert.deepEqual(newEntries[vector.entryIndex], syntheticJwsLogEntry(jws));
  const oldLeaves = oldEntries.map(leaf);
  const newLeaves = newEntries.map(leaf);
  assert.deepEqual(decode(newFields.levelZeroTileBase64), Buffer.concat(newLeaves));
  assert.deepEqual(decode(newFields.levelZeroTileBase64).subarray(0, 5 * 32),
    decode(oldFields.levelZeroTileBase64));
  assert.equal(root(newLeaves).toString('hex'), vector.currentRootSha256);
  assert.equal(leaf(syntheticJwsLogEntry(jws)).toString('hex'), vector.commonLeafSha256);
  assert.deepEqual(newFields.inclusionPathHex,
    inclusion(vector.entryIndex, newLeaves).map(value => value.toString('hex')));
  assert.deepEqual(newFields.consistencyPathHex,
    consistency(5, newLeaves).map(value => value.toString('hex')));

  const trusted = {
    origin: vector.logOrigin, keyName: vector.logKeyName,
    keyIdHex: vector.logKeyIdHex, publicKeyRawHex: vector.logPublicKeyRawHex,
    previousCheckpointNoteBytes: decode(oldFields.checkpointNoteBase64),
  };
  assert.equal(trusted.origin, policyFixture.origin);
  assert.equal(trusted.keyIdHex, policyFixture.keyIdHex);
  assert.equal(trusted.publicKeyRawHex, policyFixture.publicKeyRawHex);
  const oldChecked = verifySyntheticTiledLogProof(jws,
    restoreSyntheticLogProofArtifact(oldProof), {
      ...trusted, previousCheckpointNoteBytes: decode(policyFixture.previousCheckpointBase64),
    });
  assert.equal(oldChecked.currentSize, 5);
  assert.equal(oldChecked.checkpointSha256, vector.previousCheckpointSha256);
  const checked = verifySyntheticTiledLogProof(jws,
    restoreSyntheticLogProofArtifact(newProof), trusted);
  assert.equal(checked.previousSize, vector.previousSize);
  assert.equal(checked.currentSize, vector.currentSize);
  assert.equal(checked.index, vector.entryIndex);
  assert.equal(checked.leafSha256, oldChecked.leafSha256);
  assert.equal(checked.checkpointSha256, vector.currentCheckpointSha256);
  assert.equal(checked.previousCheckpointSha256, oldChecked.checkpointSha256);

  const changedEntry = Buffer.from(decode(newFields.entryBundleBase64));
  changedEntry[changedEntry.length - 1] ^= 1;
  const changedProof = {...newFields, entryBundleBase64: changedEntry.toString('base64')};
  assert.throws(() => verifySyntheticTiledLogProof(jws,
    restoreSyntheticLogProofArtifact(Buffer.from(JSON.stringify(changedProof), 'utf8')),
    trusted),
    /tile disagree|Tile does not reconstruct/);
  const changedJws = Buffer.from(jws);
  changedJws[changedJws.length - 1] ^= 1;
  assert.throws(() => verifySyntheticTiledLogProof(changedJws,
    restoreSyntheticLogProofArtifact(newProof), trusted), /Logged entry differs/);
  assert.deepEqual(vector.claims, {
    deployedLogEstablished: false, trustedLogKeyEstablished: false,
    witnessedCommonViewEstablished: false, trustedTsaTimeEstablished: false,
    webauthnRuntimeDemonstrated: false,
  });
});

test('the appended proof changes the outer bytes and requires its own second transaction', () => {
  assert.equal(oldSnapshot.length, vector.originalSnapshotLength);
  assert.equal(sha(oldSnapshot), vector.originalSnapshotSha256);
  assert.equal(newSnapshot.length, vector.appendedSnapshotLength);
  assert.equal(sha(newSnapshot), vector.appendedSnapshotSha256);
  const originalFields = JSON.parse(oldSnapshot.toString('utf8'));
  const appendedFields = JSON.parse(newSnapshot.toString('utf8'));
  const originalRestored = restoreSyntheticOuterEvidence(oldSnapshot);
  assert.deepEqual(originalRestored.serializeBytes(), oldSnapshot);
  assert.deepEqual(originalRestored.unverifiedLogArtifactBytes(), oldProof);
  assert.deepEqual({...appendedFields,
    unverifiedLogArtifactBase64: originalFields.unverifiedLogArtifactBase64},
  originalFields);
  assert.deepEqual(freezeSyntheticOuterEvidence(jws, firstRequest)
    .withTimestampResponse(firstResponse).withUnverifiedLogArtifact(newProof)
    .serializeBytes(), newSnapshot);
  const restored = restoreSyntheticOuterEvidence(newSnapshot);
  assert.deepEqual(restored.serializeBytes(), newSnapshot);
  assert.deepEqual(restored.compactJwsBytes(), jws);
  assert.deepEqual(restored.timestampRequestDerBytes(), firstRequest);
  assert.deepEqual(restored.timestampResponseDerBytes(), firstResponse);
  assert.deepEqual(restored.unverifiedLogArtifactBytes(), newProof);
  const reordered = Buffer.from(JSON.stringify(
    Object.fromEntries(Object.entries(appendedFields).reverse())), 'utf8');
  const reorderedRestored = restoreSyntheticOuterEvidence(reordered);
  assert.deepEqual(reorderedRestored.serializeBytes(), reordered);
  assert.deepEqual(reorderedRestored.unverifiedLogArtifactBytes(), newProof);
  assert(verifyTimestamp(jws, firstRequest, firstResponse, 'data'));
  assert(verifyTimestamp(jws, firstRequest, firstResponse, 'query'));

  assert.equal(sha(oldRequest), vector.originalLaterRequestSha256);
  assert.equal(sha(oldResponse), vector.originalLaterResponseSha256);
  assert.equal(sha(newRequest), vector.appendedLaterRequestSha256);
  assert.equal(sha(newResponse), vector.appendedLaterResponseSha256);
  const imprint = Buffer.from(vector.originalSnapshotSha256, 'hex');
  const position = oldRequest.indexOf(imprint);
  assert(position >= 0);
  assert.equal(oldRequest.lastIndexOf(imprint), position);
  const expectedRequest = Buffer.from(oldRequest);
  Buffer.from(vector.appendedSnapshotSha256, 'hex').copy(expectedRequest, position);
  assert.deepEqual(newRequest, expectedRequest);
  assert(verifyTimestamp(oldSnapshot, oldRequest, oldResponse, 'data'));
  assert(verifyTimestamp(oldSnapshot, oldRequest, oldResponse, 'query'));
  assert.equal(verifyTimestamp(newSnapshot, oldRequest, oldResponse, 'data'), false);
  assert.equal(verifyTimestamp(newSnapshot, newRequest, oldResponse, 'query'), false);
  assert.equal(verifyTimestamp(reorderedRestored.serializeBytes(), newRequest,
    newResponse, 'data'), false);
  assert(verifyTimestamp(newSnapshot, newRequest, newResponse, 'data'));
  assert(verifyTimestamp(newSnapshot, newRequest, newResponse, 'query'));
  assert.equal(verifyTimestamp(oldSnapshot, newRequest, newResponse, 'data'), false);
  assert.equal(verifyTimestamp(newSnapshot, oldRequest, newResponse, 'query'), false);
  const changed = Buffer.from(newSnapshot);
  changed[changed.length - 1] ^= 1;
  assert.equal(verifyTimestamp(changed, newRequest, newResponse, 'data'), false);
  assert(verifyTimestamp(newSnapshot, newRequest, newResponse, 'data'));

  const later = freezeSyntheticLaterTimestampTarget(restored.serializeBytes())
    .withLaterRequestDer(newRequest).withLaterResponseDer(newResponse);
  const recovered = restoreSyntheticLaterTimestampRecord(later.serializeBytes());
  assert.deepEqual(recovered.targetSnapshotBytes(), newSnapshot);
  assert.deepEqual(recovered.laterRequestDerBytes(), newRequest);
  assert.deepEqual(recovered.laterResponseDerBytes(), newResponse);
});
