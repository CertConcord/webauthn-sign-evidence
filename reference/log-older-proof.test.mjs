import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {restoreSyntheticLogProofArtifact, syntheticJwsLogEntry, verifySyntheticOlderLogProof,
  verifySyntheticTiledLogProof} from './log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('log-older-proof.json');
const transition = load(vector.transitionVector);
const larger = load(vector.largerVector);
const testPolicy = load('log-test-policy.json');
const base64 = value => Buffer.from(value, 'base64');
const jws = Buffer.from(load('optional-jws.json').compactAscii, 'ascii');
const jwsEntry = syntheticJwsLogEntry(jws);
const sha256 = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest();
const node = (left, right) => sha256(Buffer.from([1]), left, right);
const leaf = entry => sha256(Buffer.from([0]), entry);
const changed = value => (value[0] === '0' ? '1' : '0') + value.slice(1);

const artifacts = {
  five: load('log-proof.json').proofArtifactBase64,
  seven: load('same-log-append-renewal.json').appendedProofArtifactBase64,
  fork: load('same-log-split-view.json').forkProofArtifactBase64,
};
const restored = name => restoreSyntheticLogProofArtifact(base64(artifacts[name]));

function unframe(bundle) {
  const entries = [];
  for (let offset = 0; offset < bundle.length;) {
    const end = offset + 2 + bundle.readUInt16BE(offset);
    entries.push(bundle.subarray(offset + 2, end));
    offset = end;
  }
  return entries;
}
const frame = entries => Buffer.concat(entries.flatMap(entry => {
  const length = Buffer.alloc(2);
  length.writeUInt16BE(entry.length);
  return [length, entry];
}));
const firstSeven = unframe(restored('seven').entryBundleBytes);
const entryAt = index => index < 7 ? firstSeven[index] :
  larger.entries.jwsIndexes.includes(index) ? jwsEntry :
    Buffer.from(larger.entries.label + index, 'utf8');
const tileProof = (entries, entryIndex, inclusionPathHex, consistencyPathHex) => ({entryIndex,
  entryBundleBytes: frame(entries), levelZeroTileBytes: Buffer.concat(entries.map(leaf)),
  inclusionPathHex: [...inclusionPathHex], consistencyPathHex: [...consistencyPathHex]});

function noteBytes(name) {
  const [prefix, rest] = name.split(':');
  if (rest === undefined) return base64(vector.notes[prefix]);
  if (prefix === 'policy') return base64(testPolicy.previousCheckpointBase64);
  if (prefix === 'artifact') return restored(rest).checkpointNoteBytes;
  return base64({transition, larger}[prefix].notes[rest]);
}
function proofOf({proof: name, note}) {
  let proof;
  if (name === 'three') {
    const three = firstSeven.slice(0, 3);
    proof = tileProof(three, 2, [node(leaf(three[0]), leaf(three[1])).toString('hex')], []);
  } else if (name.startsWith('larger:')) {
    const item = larger.accepted.find(entry => entry.id === name.slice('larger:'.length));
    const start = item.index - item.index % 256;
    proof = tileProof(Array.from({length: Math.min(256, item.size - start)},
      (_, i) => entryAt(start + i)), item.index, item.inclusionPathHex, item.consistencyPathHex);
  } else proof = restored(name);
  return {...proof, checkpointNoteBytes: noteBytes(note)};
}
const trustOf = scheme => scheme === 'ml-dsa-87' ? transition.mlDsa87Policy :
  {origin: testPolicy.origin, keyName: testPolicy.keyName, keyIdHex: testPolicy.keyIdHex,
    publicKeyRawHex: testPolicy.publicKeyRawHex, signatureScheme: scheme};

const changes = {
  'own-path-damaged': input => {
    input.proof.consistencyPathHex = ['damaged'];
  },
  'path-node-changed': input => input.path.push(changed(input.path.pop())),
  'path-one-node-short': input => input.path.pop(),
  'path-one-node-long': input => input.path.push(input.path[0]),
  'accepted-signature-changed': input => {
    const text = input.accepted.toString('utf8');
    const [, line] = text.split('\n\n');
    const signature = base64(line.trimEnd().split(' ').at(-1));
    signature[signature.length - 100] ^= 1;
    input.accepted = Buffer.from(text.replace(line.trimEnd().split(' ').at(-1),
      signature.toString('base64')), 'utf8');
  },
  'inclusion-node-changed': input => input.proof.inclusionPathHex.unshift(
    changed(input.proof.inclusionPathHex.shift())),
  'another-jws': input => {
    input.jws = Buffer.from('another.compact.jws', 'ascii');
  },
};
function inputOf(item) {
  const input = {jws, proof: proofOf(item), path: [...vector.paths[item.path]],
    accepted: noteBytes(item.accepted)};
  if (item.change) changes[item.change](input);
  return input;
}
const run = (input, scheme) => verifySyntheticOlderLogProof(input.jws, input.proof, input.path,
  {...trustOf(scheme), acceptedCheckpointNoteBytes: input.accepted});
const checkpointOf = bytes => {
  const [, size, root] = bytes.toString('utf8').split('\n');
  return {size: Number(size), root: base64(root).toString('hex')};
};
const accepted = id => vector.accepted.find(item => item.id === id);
const rejected = id => vector.rejected.find(item => item.id === id);

// RFC 9162 section 2.1.4.2.
function consistentRoots(first, second, firstRoot, path) {
  const nodes = path.map(value => Buffer.from(value, 'hex'));
  if (Number.isInteger(Math.log2(first))) nodes.unshift(Buffer.from(firstRoot, 'hex'));
  let [fn, sn] = [first - 1, second - 1];
  while (fn % 2 === 1) [fn, sn] = [Math.floor(fn / 2), Math.floor(sn / 2)];
  let [fr, sr] = [nodes[0], nodes[0]];
  for (const c of nodes.slice(1)) {
    assert.notEqual(sn, 0);
    if (fn % 2 === 1 || fn === sn) {
      [fr, sr] = [node(c, fr), node(c, sr)];
      while (fn % 2 === 0 && fn !== 0) [fn, sn] = [fn / 2, Math.floor(sn / 2)];
    } else sr = node(sr, c);
    [fn, sn] = [Math.floor(fn / 2), Math.floor(sn / 2)];
  }
  assert.equal(sn, 0);
  return [fr.toString('hex'), sr.toString('hex')];
}

test('the RFC 9162 algorithm accepts the path of every accepted case', () => {
  for (const item of vector.accepted) {
    const [older, later] = [noteBytes(item.note), noteBytes(item.accepted)].map(checkpointOf);
    assert.deepEqual(consistentRoots(older.size, later.size, older.root, vector.paths[item.path]),
      [older.root, later.root], item.id);
  }
});

test('each accepted case returns both checkpoints under their own names', async context => {
  for (const item of vector.accepted)
    await context.test(item.id, () => {
      const input = inputOf(item);
      const result = run(input, item.scheme);
      const [older, later] = [input.proof.checkpointNoteBytes, input.accepted];
      const {checkpointTimestamp, acceptedCheckpointTimestamp, classicalSignatures, ...common} = result;
      assert.deepEqual(common, {
        entrySha256: sha256(jwsEntry).toString('hex'), leafSha256: leaf(jwsEntry).toString('hex'),
        index: input.proof.entryIndex,
        checkpointSize: checkpointOf(older).size, checkpointSha256: sha256(older).toString('hex'),
        acceptedSize: checkpointOf(later).size,
        acceptedCheckpointSha256: sha256(later).toString('hex'),
      });
      assert(Object.isFrozen(result));
      const lines = [older, later].map(note => note.toString('utf8').split('\n\n')[1]
        .trimEnd().split('\n').map(line => base64(line.split(' ').at(-1))));
      if (item.scheme === 'ml-dsa-87') {
        assert.equal(classicalSignatures, undefined);
        assert.deepEqual([checkpointTimestamp, acceptedCheckpointTimestamp],
          lines.map(all => all.find(bytes => bytes.length > 68).readBigUInt64BE(4).toString()));
      } else {
        assert.equal(checkpointTimestamp, undefined);
        assert.equal(acceptedCheckpointTimestamp, undefined);
        assert.deepEqual(classicalSignatures, lines.map(all => ({algorithm: 'ed25519',
          role: 'log-checkpoint', signatureHash: sha256(all.find(bytes => bytes.length === 68)
            .subarray(4)).toString('hex')})));
      }
    });
});

test('each rejected case gives the recorded error', async context => {
  for (const item of vector.rejected)
    await context.test(item.id, () =>
      assert.throws(() => run(inputOf(item), item.scheme),
        {name: 'TypeError', message: item.error}));
});

test('only the consistency path separates the other tree from the accepted log', () => {
  const [fork, same] = [rejected('other-tree-of-the-same-log'), accepted('same-log-of-seven-entries')];
  assert.deepEqual([fork.accepted, fork.path], [same.accepted, same.path]);
  const {proof} = inputOf(fork);
  // Against its own checkpoint, the proof from the other tree is valid.
  const own = verifySyntheticTiledLogProof(jws, {...proof, consistencyPathHex: []},
    {...trustOf(fork.scheme), previousCheckpointNoteBytes: proof.checkpointNoteBytes});
  assert.equal(own.currentSize, 7);
});

test('the function for a new proof still rejects the older proof', () => {
  const {proof, path, accepted: later} = inputOf(accepted('older-size-is-not-a-power-of-two'));
  assert.throws(() => verifySyntheticTiledLogProof(jws, {...proof, consistencyPathHex: path},
    {...trustOf('ml-dsa-87'), previousCheckpointNoteBytes: later}),
  {message: 'Previous checkpoint is larger than the current checkpoint'});
});

test('two steps cross the change of algorithm through one transition checkpoint', () => {
  const first = accepted('ed25519-proof-to-the-transition-checkpoint');
  const second = accepted('ml-dsa-87-from-the-transition-checkpoint');
  const [before, after] = [first, second].map(item => run(inputOf(item), item.scheme));
  assert.equal(before.acceptedCheckpointSha256, after.checkpointSha256);
  assert.deepEqual([before.index, before.leafSha256], [after.index, after.leafSha256]);
});

test('proof and path access cannot change the accepted checkpoint or the policy', () => {
  const input = inputOf(accepted('older-size-is-not-a-power-of-two'));
  const policy = {...trustOf('ml-dsa-87'), acceptedCheckpointNoteBytes: input.accepted};
  const reads = [];
  const attack = name => {
    reads.push(name);
    input.accepted.fill(0);
    for (const field of Object.keys(policy)) policy[field] = undefined;
  };
  const watch = (target, label) => new Proxy(target, {get(object, name) {
    attack(label ?? name);
    return object[name];
  }});
  const result = verifySyntheticOlderLogProof(jws, watch(input.proof),
    watch(input.path, 'later path'), policy);
  assert.equal(result.acceptedSize, 65537);
  assert(reads.includes('later path') && reads.includes('entryIndex'));
  assert(!reads.includes('consistencyPathHex'));
});

test('the accepted checkpoint is taken only from its own policy field', () => {
  const {proof, path, accepted: later} = inputOf(accepted('older-size-is-a-power-of-two'));
  assert.throws(() => verifySyntheticOlderLogProof(jws, proof, path,
    {...trustOf('ml-dsa-87'), previousCheckpointNoteBytes: later}),
  {message: 'accepted checkpoint must be native bytes'});
});
