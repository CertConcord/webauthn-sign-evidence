import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {restoreSyntheticLogProofArtifact, verifySyntheticTiledLogProof} from './log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('log-equal-size-checkpoint.json');
const transition = load(vector.transitionVector);
const policy = load('log-test-policy.json');
const base64 = value => Buffer.from(value, 'base64');
const jws = Buffer.from(load('optional-jws.json').compactAscii, 'ascii');
const threeToFive = restoreSyntheticLogProofArtifact(base64(load('log-proof.json').proofArtifactBase64));
const fiveToSeven = restoreSyntheticLogProofArtifact(
  base64(load('same-log-append-renewal.json').appendedProofArtifactBase64));
const noteBytes = name => base64(name.startsWith('transition:') ?
  transition.notes[name.slice('transition:'.length)] : vector.notes[name]);
const size = note => Number(note.toString('utf8').split('\n')[1]);
const paths = {empty: [], 'three-to-five': threeToFive.consistencyPathHex,
  'five-to-seven': fiveToSeven.consistencyPathHex};
const trust = {
  'ed25519-external': {signatureScheme: 'ed25519-external', origin: policy.origin,
    keyName: policy.keyName, keyIdHex: policy.keyIdHex, publicKeyRawHex: policy.publicKeyRawHex},
  'ml-dsa-87': transition.mlDsa87Policy,
};

function run(item) {
  const current = noteBytes(item.proof);
  return verifySyntheticTiledLogProof(jws, {
    ...(size(current) === 7 ? fiveToSeven : threeToFive),
    checkpointNoteBytes: current, consistencyPathHex: paths[item.consistencyPath],
  }, {...trust[item.scheme], previousCheckpointNoteBytes: noteBytes(item.accepted)});
}
const cases = new Map(vector.cases.map(item => [item.id, item]));
const sha256 = value => createHash('sha256').update(value).digest('hex');

test('each case gives the recorded result', async context => {
  for (const item of vector.cases)
    await context.test(item.id, () => {
      if (item.expected.result === 'reject') {
        assert.throws(() => run(item), {name: 'TypeError', message: item.expected.error});
        return;
      }
      const result = run(item);
      assert.deepEqual([result.previousSize, result.currentSize], [5, 5]);
      assert.equal(result.previousCheckpointSha256, sha256(noteBytes(item.accepted)));
      assert.equal(result.checkpointSha256, sha256(noteBytes(item.proof)));
    });
});

test('an equal size keeps both Ed25519 entries', () => {
  const {classicalSignatures} = run(cases.get('same-ed25519-checkpoint'));
  assert.equal(classicalSignatures.length, 2);
  assert.deepEqual(classicalSignatures[0], classicalSignatures[1]);
});

test('an equal size shows both ML-DSA-87 timestamps in either order', () => {
  const [first, later] = [transition.transitionTimestamp,
    String(BigInt(transition.nextTimestamp) + 1n)];
  for (const [id, expected] of [['proof-signed-later', [first, later]],
    ['proof-signed-earlier', [later, first]]]) {
    const result = run(cases.get(id));
    assert.deepEqual([result.previousCheckpointTimestamp, result.checkpointTimestamp], expected);
  }
});

test('the other tree of size 5 differs from the accepted one only in its root', () => {
  const [other, five] = ['fiveOtherTree', 'transition:fiveBoth'].map(name =>
    noteBytes(name).toString('utf8').split('\n'));
  assert.deepEqual(other.slice(0, 2), five.slice(0, 2));
  assert.equal(base64(other[2]).toString('hex'), sha256(vector.otherRootLabel));
  assert.notEqual(other[2], five[2]);
});
