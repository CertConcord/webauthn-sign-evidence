import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {restoreSyntheticLogProofArtifact, verifySyntheticTiledLogProof} from './log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('log-signature-transition.json');
const log = load('log-proof.json');
const policy = load('log-test-policy.json');
const append = load('same-log-append-renewal.json');
const base64 = value => Buffer.from(value, 'base64');
const jws = Buffer.from(load('optional-jws.json').compactAscii, 'ascii');
const noteBytes = name => base64(vector.notes[name]);
const threeToFive = restoreSyntheticLogProofArtifact(base64(log.proofArtifactBase64));
const fiveToSeven = restoreSyntheticLogProofArtifact(base64(append.appendedProofArtifactBase64));

// The Ed25519 and ML-DSA-87 policies name one log origin but different keys.
const ed25519 = {origin: policy.origin, keyName: policy.keyName, keyIdHex: policy.keyIdHex,
  publicKeyRawHex: policy.publicKeyRawHex};
const mlDsa87 = vector.mlDsa87Policy;

function step(trust, proof, previous, current, changedPath = false) {
  const consistencyPathHex = [...proof.consistencyPathHex];
  if (changedPath) consistencyPathHex[0] = 'ff'.repeat(32);
  return verifySyntheticTiledLogProof(jws,
    {...proof, checkpointNoteBytes: current, consistencyPathHex},
    {...trust, previousCheckpointNoteBytes: previous});
}

const signatureHashes = note => note.toString('utf8').split('\n\n')[1].trimEnd().split('\n')
  .map(line => createHash('sha256')
    .update(base64(line.slice(line.lastIndexOf(' ') + 1)).subarray(4)).digest('hex'));
const lines = note => note.toString('utf8').split('\n\n')[1].trimEnd().split('\n');

test('every Ed25519 line is copied from a merged vector', () => {
  const merged = new Set([base64(log.proof.checkpointNoteBase64),
    Buffer.from(fiveToSeven.checkpointNoteBytes)].flatMap(lines));
  const keyId = Buffer.from(mlDsa87.keyIdHex, 'hex');
  const otherKeyId = Buffer.from(vector.otherMlDsa87KeyIdHex, 'hex');
  for (const name of Object.keys(vector.notes)) {
    const added = lines(noteBytes(name)).filter(line => !merged.has(line));
    for (const line of added) {
      const signature = base64(line.slice(line.lastIndexOf(' ') + 1));
      assert.equal(signature.length, 4 + 8 + 4627, name);
      assert([keyId, otherKeyId].some(id => signature.subarray(0, 4).equals(id)), name);
    }
  }
  assert.deepEqual(noteBytes('fiveEd25519'), base64(log.proof.checkpointNoteBase64));
});

test('each step gives the recorded result and lists its classical signatures', async context => {
  for (const item of vector.cases)
    await context.test(item.id, () => {
      const [five, seven] = [noteBytes(item.five), noteBytes(item.seven)];
      const three = base64(policy.previousCheckpointBase64);
      const changed = item.changedConsistencyPath;
      const steps = {
        ed25519From3To5: [ed25519, threeToFive, three, five],
        ed25519From5To7: [ed25519, fiveToSeven, five, seven, changed],
        mlDsa87From5To7: [mlDsa87, fiveToSeven, five, seven, changed],
      };
      for (const [name, input] of Object.entries(steps)) {
        const expected = item[name];
        if (expected.result === 'reject') {
          assert.throws(() => step(...input), {name: 'TypeError', message: expected.error}, name);
          continue;
        }
        const result = step(...input);
        if (input[0] === mlDsa87) {
          assert.equal('classicalSignatures' in result, false, name);
          continue;
        }
        // Both signatures of an Ed25519 step follow the tier A deadline.
        assert.equal(result.classicalSignatures.length, 2, name);
        [input[2], input[3]].forEach((note, index) => assert(signatureHashes(note)
          .includes(result.classicalSignatures[index].signatureHash), name));
      }
    });
});

test('one checkpoint with both signatures joins the two steps', () => {
  const five = noteBytes('fiveBoth');
  const before = step(ed25519, threeToFive, base64(policy.previousCheckpointBase64), five);
  const after = step(mlDsa87, fiveToSeven, five, noteBytes('sevenMlDsa87'));
  assert.equal(before.checkpointSha256, after.previousCheckpointSha256);
  assert.deepEqual([before.previousSize, before.currentSize, after.previousSize, after.currentSize],
    [3, 5, 5, 7]);
  assert.equal(before.leafSha256, after.leafSha256);
  // The log states this time itself; it is not evidence from another party.
  assert.equal(after.previousCheckpointTimestamp, vector.transitionTimestamp);
  assert.equal(after.checkpointTimestamp, vector.nextTimestamp);
});

test('the ML-DSA-87 key name equals the origin and the text has three lines', () => {
  const five = noteBytes('fiveBoth');
  assert.throws(() => step({...mlDsa87, keyName: 'example.invalid/other-name'}, fiveToSeven, five,
    noteBytes('sevenMlDsa87')), /key name must equal the log origin/);
  assert.equal(five.toString('utf8').split('\n\n')[0].split('\n').length, 3);
  const extended = Buffer.from(five.toString('utf8').replace('\n\n', '\nextension\n\n'), 'utf8');
  assert.throws(() => step(mlDsa87, fiveToSeven, extended, noteBytes('sevenMlDsa87')),
    {message: 'No trusted checkpoint signature'});
});
