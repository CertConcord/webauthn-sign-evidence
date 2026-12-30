import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {restoreSyntheticLogProofArtifact, verifySyntheticLogKeyChange,
  verifySyntheticOlderLogProof, verifySyntheticTiledLogProof} from './log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('log-key-change.json');
const transition = load('log-signature-transition.json');
const testPolicy = load('log-test-policy.json');
const base64 = value => Buffer.from(value, 'base64');
const jws = Buffer.from(load('optional-jws.json').compactAscii, 'ascii');
const noteBytes = name => base64(vector.notes[name]);
const proofFive = restoreSyntheticLogProofArtifact(base64(load('log-proof.json').proofArtifactBase64));
const proofSeven = restoreSyntheticLogProofArtifact(
  base64(load('same-log-append-renewal.json').appendedProofArtifactBase64));

// The first three entries of the tree of size five, as a stored proof of size three.
const proofThree = (() => {
  const bundle = Buffer.from(proofFive.entryBundleBytes);
  let end = 0;
  for (let count = 0; count < 3; count++) end += 2 + bundle.readUInt16BE(end);
  const tile = Buffer.from(proofFive.levelZeroTileBytes).subarray(0, 96);
  const sibling = createHash('sha256').update(Buffer.concat([Buffer.from([1]), tile.subarray(0, 64)]));
  return {entryIndex: 2, entryBundleBytes: bundle.subarray(0, end), levelZeroTileBytes: tile,
    inclusionPathHex: [sibling.digest('hex')], consistencyPathHex: []};
})();
const proofs = {three: proofThree, five: proofFive, seven: proofSeven};
const treeOf = name => name.split(' ')[0];

// Returns the input of one step, for the function of the two steps.
function step(call, policy, {from, to}) {
  const path = treeOf(from) === treeOf(to) ? [] : proofs[treeOf(to)].consistencyPathHex;
  if (call === 'older')
    return {proof: {...proofs[treeOf(from)], checkpointNoteBytes: noteBytes(from)},
      laterConsistencyPathHex: path,
      policy: {...policy, acceptedCheckpointNoteBytes: noteBytes(to)}};
  return {proof: {...proofs[treeOf(to)], checkpointNoteBytes: noteBytes(to), consistencyPathHex: path},
    policy: {...policy, previousCheckpointNoteBytes: noteBytes(from)}};
}
const alone = ({proof, laterConsistencyPathHex, policy}) => laterConsistencyPathHex === undefined ?
  verifySyntheticTiledLogProof(jws, proof, policy) :
  verifySyntheticOlderLogProof(jws, proof, laterConsistencyPathHex, policy);

function expectResult(expected, call) {
  if (expected.result === 'accept') return call();
  assert.throws(call, {name: 'TypeError', message: expected.error});
}

test('each step and the function of both steps give the recorded result', async context => {
  for (const item of vector.cases)
    await context.test(item.id, () => {
      const before = step(item.call, vector.oldKeyPolicy, item.oldKey);
      const after = step(item.call, vector.newKeyPolicy, item.newKey);
      const oldKey = expectResult(item.expected.oldKey, () => alone(before));
      const newKey = expectResult(item.expected.newKey, () => alone(after));
      const result = expectResult(item.expected.change,
        () => verifySyntheticLogKeyChange(jws, before, after));
      if (result === undefined) return;
      assert.deepEqual(result, {oldKey, newKey});
      assert(Object.isFrozen(result));
    });
});

test('one key refuses the times that the steps of a key change each accept', () => {
  assert.throws(() => alone(step('tiled', vector.newKeyPolicy,
    {from: 'five old-250 new-230', to: 'seven new-200'})),
  {message: 'Previous ML-DSA-87 checkpoint is later than the current checkpoint'});
});

test('an Ed25519 step has no signed time and is refused', () => {
  const {origin, keyName, keyIdHex, publicKeyRawHex} = testPolicy;
  const joint = base64(transition.notes.fiveBoth);
  const before = {proof: {...proofFive, checkpointNoteBytes: joint}, policy: {origin, keyName,
    keyIdHex, publicKeyRawHex, previousCheckpointNoteBytes: base64(testPolicy.previousCheckpointBase64)}};
  const after = {proof: {...proofSeven, checkpointNoteBytes: base64(transition.notes.sevenMlDsa87)},
    policy: {...transition.mlDsa87Policy, previousCheckpointNoteBytes: joint}};
  alone(before);
  alone(after);
  assert.throws(() => verifySyntheticLogKeyChange(jws, before, after),
    {name: 'TypeError', message: 'A log key change requires two ML-DSA-87 steps'});
  assert.throws(() => verifySyntheticLogKeyChange(jws, after, before),
    {name: 'TypeError', message: 'A log key change requires two ML-DSA-87 steps'});
});

test('a missing step is refused', () => {
  const [{call, oldKey, newKey}] = vector.cases;
  const before = step(call, vector.oldKeyPolicy, oldKey);
  const after = step(call, vector.newKeyPolicy, newKey);
  for (const missing of [null, undefined, 'step', {}]) {
    assert.throws(() => verifySyntheticLogKeyChange(jws, missing, after),
      {name: 'TypeError', message: 'Proof and independent log policy are required'});
    assert.throws(() => verifySyntheticLogKeyChange(jws, before, missing),
      {name: 'TypeError', message: 'Proof and independent log policy are required'});
  }
});

test('every signature line has the key and the time that the note name gives', () => {
  const keyIds = {old: vector.oldKeyPolicy.keyIdHex, new: vector.newKeyPolicy.keyIdHex,
    other: transition.otherMlDsa87KeyIdHex};
  for (const [name, value] of Object.entries(vector.notes)) {
    const [text, signatures] = base64(value).toString('utf8').split('\n\n');
    const [tree, ...signers] = name.split(' ');
    assert.equal(text.split('\n')[1], {three: '3', five: '5', seven: '7'}[tree], name);
    assert.deepEqual(signatures.trimEnd().split('\n').map(line => {
      const signature = base64(line.slice(line.lastIndexOf(' ') + 1));
      return [signature.subarray(0, 4).toString('hex'), signature.readBigUInt64BE(4), signature.length];
    }), signers.map(signer => {
      const [key, seconds] = signer.split('-');
      return [keyIds[key], 1798000000n + BigInt(seconds), 4 + 8 + 4627];
    }), name);
  }
});

test('one key is no change of the key', () => {
  const [{call, oldKey, newKey}] = vector.cases;
  const before = step(call, vector.oldKeyPolicy, oldKey);
  // Both steps under the old key: each of them verifies by itself.
  const same = step(call, vector.oldKeyPolicy, {...newKey, to: newKey.from});
  assert.throws(() => verifySyntheticLogKeyChange(jws, before, before),
    {name: 'TypeError', message: 'The two steps of a log key change have the same key'});
  assert.throws(() => verifySyntheticLogKeyChange(jws, same, same),
    {name: 'TypeError', message: 'The two steps of a log key change have the same key'});
});

test('the future skew of a policy is read once', () => {
  const [{call, oldKey}] = vector.cases;
  const {proof, policy} = step('tiled', vector.oldKeyPolicy, call === 'tiled' ? oldKey : {from: oldKey.from, to: oldKey.to});
  let reads = 0;
  verifySyntheticTiledLogProof(jws, proof, {...policy, get maxFutureSkew() { reads++; return 30; }});
  assert.equal(reads, 1);
});
