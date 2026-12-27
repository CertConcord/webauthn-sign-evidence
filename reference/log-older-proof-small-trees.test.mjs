import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {restoreSyntheticLogProofArtifact, verifySyntheticOlderLogProof} from './log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const base64 = value => Buffer.from(value, 'base64');
const vector = load('log-older-proof-small-trees.json');
const policy = load(vector.transitionVector).mlDsa87Policy;
const jws = Buffer.from(load('optional-jws.json').compactAscii, 'ascii');
const errors = {
  'accepted-not-larger': 'Accepted checkpoint is not larger than the checkpoint of the proof',
  'consistency-node': 'consistency node 0 must be a 32-byte lowercase hex hash',
};
const sizeOf = note => Number(note.toString('utf8').split('\n')[1]);

test('each proof from a small tree gives the recorded result', async context => {
  for (const {id, proof, accepted, consistencyPathHex, expected} of vector.cases)
    await context.test(id, () => {
      const stored = restoreSyntheticLogProofArtifact(base64(vector.proofArtifactsBase64[proof]));
      assert.deepEqual(stored.checkpointNoteBytes, base64(vector.notes[proof]));
      const acceptedCheckpointNoteBytes = base64(vector.notes[accepted]);
      const call = () => verifySyntheticOlderLogProof(jws, stored, consistencyPathHex,
        {...policy, acceptedCheckpointNoteBytes});
      if (expected !== 'read') return assert.throws(call, {name: 'TypeError', message: errors[expected]});
      const result = call();
      assert.deepEqual([result.checkpointSize, result.acceptedSize],
        [sizeOf(stored.checkpointNoteBytes), sizeOf(acceptedCheckpointNoteBytes)]);
    });
});

test('the accepted times are equal in one case and later in the others', () => {
  const textOf = name => base64(vector.notes[name]).toString('utf8');
  const timeOf = name => base64(textOf(name).trimEnd().split(' ').at(-1)).readBigUInt64BE(4);
  for (const {id, proof, accepted, expected} of vector.cases)
    if (expected === 'read')
      assert.equal(timeOf(accepted) === timeOf(proof), id === 'from-9-to-10-at-the-same-time', id);
  const [nine, nineLater] = ['nine', 'nineLater'].map(name => textOf(name).split('\n').slice(0, 3));
  assert.deepEqual(nine, nineLater);
});
