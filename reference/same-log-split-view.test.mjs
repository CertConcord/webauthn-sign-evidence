import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {restoreSyntheticLogProofArtifact, syntheticJwsLogEntry,
  verifySyntheticTiledLogProof} from './log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('same-log-split-view.json');
const firstVector = load('same-log-append-renewal.json');
const old = load('log-proof.json');
const policyFixture = load('log-test-policy.json');
const jws = Buffer.from(load('optional-jws.json').compactAscii, 'ascii');
const decode = value => Buffer.from(value, 'base64');
const hash = bytes => createHash('sha256').update(bytes).digest();
const sha = bytes => hash(bytes).toString('hex');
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
const entries = encoded => {
  const bytes = decode(encoded);
  const result = [];
  for (let offset = 0; offset < bytes.length;) {
    assert(offset + 2 <= bytes.length);
    const length = bytes.readUInt16BE(offset);
    offset += 2;
    assert(offset + length <= bytes.length);
    result.push(bytes.subarray(offset, offset + length));
    offset += length;
  }
  return result;
};

const firstBytes = decode(firstVector.appendedProofArtifactBase64);
const forkBytes = decode(vector.forkProofArtifactBase64);
const first = JSON.parse(firstBytes.toString('utf8'));
const fork = JSON.parse(forkBytes.toString('utf8'));
const prior = decode(old.proof.checkpointNoteBase64);
const policy = () => ({
  origin: vector.logOrigin, keyName: vector.logKeyName,
  keyIdHex: vector.logKeyIdHex, publicKeyRawHex: vector.logPublicKeyRawHex,
  previousCheckpointNoteBytes: Buffer.from(prior),
});
const verifyProof = fields => verifySyntheticTiledLogProof(jws,
  restoreSyntheticLogProofArtifact(Buffer.from(JSON.stringify(fields), 'utf8')),
  policy());

function signedNote(encoded, size, expectedRoot) {
  const raw = decode(encoded);
  const separator = raw.indexOf(Buffer.from('\n\n'));
  assert(separator > 0);
  const signed = raw.subarray(0, separator + 1);
  const lines = signed.toString('utf8').split('\n');
  assert.deepEqual(lines.slice(0, 2), [vector.logOrigin, String(size)]);
  assert.deepEqual(decode(lines[2]), expectedRoot);
  const prefix = `— ${vector.logKeyName} `;
  const footer = raw.subarray(separator + 2).toString('utf8');
  assert(footer.startsWith(prefix) && footer.endsWith('\n'));
  const keyedSignature = decode(footer.slice(prefix.length, -1));
  assert.equal(keyedSignature.length, 68);
  assert.equal(keyedSignature.subarray(0, 4).toString('hex'), vector.logKeyIdHex);
  const publicDer = Buffer.from('302a300506032b6570032100' +
    vector.logPublicKeyRawHex, 'hex');
  const publicKey = createPublicKey({key: publicDer, format: 'der', type: 'spki'});
  assert(verify(null, signed, publicKey, keyedSignature.subarray(4)));
  return {raw, root: Buffer.from(expectedRoot)};
}

test('two same-key signed seven-leaf continuations each extend one authenticated prior', () => {
  assert.equal(sha(jws), vector.originalJwsSha256);
  assert.equal(sha(firstBytes), vector.firstProofArtifactSha256);
  assert.equal(sha(forkBytes), vector.forkProofArtifactSha256);
  assert.equal(vector.sourceMain, 'a6bba9092a68a7bb8ca715e927c345f6def99284');
  assert.equal(firstVector.sourceMain,
    'dfe8a46d6be3cff9b8c58dcdfc696919d7c93a61');
  assert.equal(vector.logOrigin, policyFixture.origin);
  assert.equal(vector.logKeyIdHex, policyFixture.keyIdHex);
  assert.equal(vector.logPublicKeyRawHex, policyFixture.publicKeyRawHex);
  const priorEntries = entries(old.proof.entryBundleBase64);
  const firstEntries = entries(first.entryBundleBase64);
  const forkEntries = entries(fork.entryBundleBase64);
  assert.equal(priorEntries.length, 5);
  assert.equal(firstEntries.length, vector.sharedCurrentSize);
  assert.equal(forkEntries.length, vector.sharedCurrentSize);
  assert.deepEqual(firstEntries.slice(0, vector.sharedPrefixEntryCount),
    forkEntries.slice(0, vector.sharedPrefixEntryCount));
  assert.deepEqual(firstEntries.slice(0, 5), priorEntries);
  assert.notDeepEqual(firstEntries[6], forkEntries[6]);
  assert.deepEqual(firstEntries[vector.jwsEntryIndex], syntheticJwsLogEntry(jws));
  assert.equal(leaf(firstEntries[vector.jwsEntryIndex]).toString('hex'),
    vector.commonJwsLeafSha256);

  const roots = [];
  for (const [proof, values] of [[first, firstEntries], [fork, forkEntries]]) {
    const leaves = values.map(leaf);
    assert.deepEqual(decode(proof.levelZeroTileBase64), Buffer.concat(leaves));
    assert.deepEqual(proof.inclusionPathHex,
      inclusion(vector.jwsEntryIndex, leaves).map(value => value.toString('hex')));
    assert.deepEqual(proof.consistencyPathHex,
      consistency(5, leaves).map(value => value.toString('hex')));
    roots.push(root(leaves));
  }
  assert.equal(roots[0].toString('hex'), vector.firstSevenLeafRootSha256);
  assert.equal(roots[1].toString('hex'), vector.forkSevenLeafRootSha256);
  assert.notDeepEqual(roots[0], roots[1]);
  const priorRoot = root(priorEntries.map(leaf));
  assert.equal(sha(signedNote(old.proof.checkpointNoteBase64, 5,
    priorRoot).raw), vector.priorCheckpointSha256);
  assert.equal(sha(signedNote(first.checkpointNoteBase64, 7,
    roots[0]).raw), vector.firstSevenLeafCheckpointSha256);
  assert.equal(sha(signedNote(fork.checkpointNoteBase64, 7,
    roots[1]).raw), vector.forkSevenLeafCheckpointSha256);

  const checkedFirst = verifyProof(first);
  const checkedFork = verifyProof(fork);
  for (const checked of [checkedFirst, checkedFork]) {
    assert.equal(checked.previousSize, 5);
    assert.equal(checked.currentSize, vector.sharedCurrentSize);
    assert.equal(checked.index, vector.jwsEntryIndex);
    assert.equal(checked.previousCheckpointSha256, vector.priorCheckpointSha256);
    assert.equal(checked.leafSha256, vector.commonJwsLeafSha256);
  }
  assert.equal(checkedFirst.checkpointSha256, vector.firstSevenLeafCheckpointSha256);
  assert.equal(checkedFork.checkpointSha256, vector.forkSevenLeafCheckpointSha256);
  assert.notEqual(checkedFirst.checkpointSha256, checkedFork.checkpointSha256);
});

test('crossed note and paths cannot turn either signed continuation into the other', () => {
  const cases = [
    ['firstEntriesWithForkNote', {...first,
      checkpointNoteBase64: fork.checkpointNoteBase64}],
    ['forkEntriesWithFirstNote', {...fork,
      checkpointNoteBase64: first.checkpointNoteBase64}],
    ['firstEntriesWithForkInclusion', {...first,
      inclusionPathHex: fork.inclusionPathHex}],
    ['forkEntriesWithFirstConsistency', {...fork,
      consistencyPathHex: first.consistencyPathHex}],
  ];
  assert.deepEqual(cases.map(([name]) => name), vector.crossedProofRejections);
  for (const [, fields] of cases)
    assert.throws(() => verifyProof(fields),
      /Tile does not reconstruct|Inclusion path|consistency proof failed/);
  assert.deepEqual(vector.claims, {
    deployedLogEstablished: false,
    witnessedCommonViewEstablished: false,
    realLogEquivocationDemonstrated: false,
  });
});
