import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {restoreSyntheticLogProofArtifact, syntheticJwsLogEntry, verifySyntheticTiledLogProof}
  from './log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('log-larger-tree.json');
const transition = load(vector.transitionVector);
const base64 = value => Buffer.from(value, 'base64');
const jws = Buffer.from(load('optional-jws.json').compactAscii, 'ascii');
const threeToFive = restoreSyntheticLogProofArtifact(base64(load('log-proof.json').proofArtifactBase64));
const seven = restoreSyntheticLogProofArtifact(
  base64(load('same-log-append-renewal.json').appendedProofArtifactBase64));
const noteBytes = name => base64(name.startsWith('transition:') ?
  transition.notes[name.slice('transition:'.length)] : vector.notes[name]);
const checkpointOf = name => {
  const [, size, root] = noteBytes(name).toString('utf8').split('\n');
  return {size: Number(size), root: base64(root).toString('hex')};
};
const sha256 = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest();
const node = (left, right) => sha256(Buffer.from([1]), left, right);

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
const merged = unframe(seven.entryBundleBytes);
const jwsEntry = syntheticJwsLogEntry(jws);
const entryAt = index => index < merged.length ? merged[index] :
  vector.entries.jwsIndexes.includes(index) ? jwsEntry :
    Buffer.from(vector.entries.label + index, 'utf8');
const leaf = entry => sha256(Buffer.from([0]), entry);
const range = (start, end) => Array.from({length: end - start}, (_, i) => entryAt(start + i));

// The whole tree, level by level: an unpaired last node moves up unchanged. The
// verifier splits from the top instead, so the two share no method.
function levels(hashes) {
  const all = [hashes];
  while (all.at(-1).length > 1) {
    const below = all.at(-1);
    const above = [];
    for (let i = 0; i < below.length; i += 2)
      above.push(i + 1 < below.length ? node(below[i], below[i + 1]) : below[i]);
    all.push(above);
  }
  return all;
}
const inclusionPath = (all, index) => all.slice(0, -1).flatMap((level, height) => {
  const sibling = level[Math.floor(index / 2 ** height) ^ 1];
  return sibling ? [sibling.toString('hex')] : [];
});

// RFC 9162 section 2.1.3.2 with BigInt positions.
function includedRoot(hash, index, size, path) {
  let [fn, sn, r] = [BigInt(index), BigInt(size) - 1n, hash];
  for (const hexNode of path) {
    const p = Buffer.from(hexNode, 'hex');
    assert.notEqual(sn, 0n);
    if (fn % 2n === 1n || fn === sn) {
      r = node(p, r);
      while (fn % 2n === 0n && fn !== 0n) [fn, sn] = [fn / 2n, sn / 2n];
    } else r = node(r, p);
    [fn, sn] = [fn / 2n, sn / 2n];
  }
  assert.equal(sn, 0n);
  return r.toString('hex');
}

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

const accepted = new Map(vector.accepted.map(item => [item.id, item]));
function proofOf(item) {
  const start = item.index - item.index % 256;
  const entries = range(start, Math.min(start + 256, item.size));
  return {entryIndex: item.index, checkpointNoteBytes: noteBytes(item.current),
    entryBundleBytes: frame(entries), levelZeroTileBytes: Buffer.concat(entries.map(leaf)),
    inclusionPathHex: [...item.inclusionPathHex], consistencyPathHex: [...item.consistencyPathHex]};
}
const run = (proof, previous) => verifySyntheticTiledLogProof(jws, proof,
  {...transition.mlDsa87Policy, previousCheckpointNoteBytes: noteBytes(previous)});

test('the log keeps the five merged entries and holds the JWS entry at each used index', () => {
  assert.deepEqual(merged.slice(0, 5), unframe(threeToFive.entryBundleBytes));
  for (const {index} of vector.accepted) assert.deepEqual(entryAt(index), jwsEntry);
});

test('an independent whole-tree calculation gives the same roots and inclusion paths', () => {
  for (const item of vector.accepted.filter(entry => entry.size <= 65537)) {
    const all = levels(range(0, item.size).map(leaf));
    assert.equal(all.at(-1)[0].toString('hex'), checkpointOf(item.current).root, item.id);
    assert.deepEqual(inclusionPath(all, item.index), item.inclusionPathHex, item.id);
  }
});

test('the RFC 9162 algorithms accept every recorded path', () => {
  for (const item of vector.accepted) {
    const [previous, current] = [checkpointOf(item.previous), checkpointOf(item.current)];
    assert.equal(current.size, item.size);
    assert.equal(includedRoot(leaf(entryAt(item.index)), item.index, item.size,
      item.inclusionPathHex), current.root, item.id);
    if (previous.size < current.size)
      assert.deepEqual(consistentRoots(previous.size, current.size, previous.root,
        item.consistencyPathHex), [previous.root, current.root], item.id);
  }
});

test('the verifier accepts every recorded proof', async context => {
  for (const item of vector.accepted)
    await context.test(item.id, () => {
      const result = run(proofOf(item), item.previous);
      assert.deepEqual([result.previousSize, result.currentSize, result.index],
        [checkpointOf(item.previous).size, item.size, item.index]);
      assert.equal(result.leafSha256, leaf(jwsEntry).toString('hex'));
    });
});

test('the size above 2^32 ends in the labeled synthetic siblings', () => {
  const item = accepted.get('index-above-32-bits');
  assert(item.index > 2 ** 32 && Number.isSafeInteger(item.size));
  assert.deepEqual(item.inclusionPathHex.slice(-2),
    vector.largeSiblingLabels.map(label => sha256(Buffer.from(label, 'utf8')).toString('hex')));
});

const changed = value => (value[0] === '0' ? '1' : '0') + value.slice(1);
function replaceEntry(proof, position) {
  const entries = unframe(proof.entryBundleBytes);
  entries[position] = Buffer.from('replaced entry', 'utf8');
  proof.entryBundleBytes = frame(entries);
  proof.levelZeroTileBytes = Buffer.concat(entries.map(leaf));
}
const changes = {
  'another-tile': proof => {
    const entries = range(0, 256);
    proof.entryBundleBytes = frame(entries);
    proof.levelZeroTileBytes = Buffer.concat(entries.map(leaf));
  },
  'full-tile-one-hash-short': proof => {
    proof.levelZeroTileBytes = proof.levelZeroTileBytes.subarray(0, -32);
  },
  'full-tile-for-partial-tile': proof => {
    proof.levelZeroTileBytes = Buffer.concat(range(256, 512).map(leaf));
  },
  'another-entry-replaced': proof => replaceEntry(proof, 7),
  'another-entry-replaced-in-one-full-tile': proof => replaceEntry(proof, 7),
  'last-path-node-changed': proof => proof.inclusionPathHex.push(
    changed(proof.inclusionPathHex.pop())),
  'first-path-node-changed': proof => proof.inclusionPathHex.unshift(
    changed(proof.inclusionPathHex.shift())),
  'another-entry-replaced-and-short-path': proof => {
    replaceEntry(proof, 7);
    proof.inclusionPathHex.pop();
  },
  'consistency-node-changed': proof => proof.consistencyPathHex.push(
    changed(proof.consistencyPathHex.pop())),
  'size-above-safe-integers': proof => {
    proof.checkpointNoteBytes = noteBytes('sizeUnsafe');
  },
  'small-tree-another-entry-replaced-and-short-path': proof => {
    replaceEntry(proof, 4);
    proof.inclusionPathHex.pop();
  },
};

test('each changed proof gives the recorded error', async context => {
  assert.deepEqual(vector.rejected.map(item => item.id), Object.keys(changes));
  for (const {id, base, error} of vector.rejected)
    await context.test(id, () => {
      const item = accepted.get(base);
      const previous = item?.previous ?? 'transition:fiveBoth';
      const proof = item ? proofOf(item) : {...threeToFive,
        checkpointNoteBytes: noteBytes('transition:fiveBoth'),
        inclusionPathHex: [...threeToFive.inclusionPathHex], consistencyPathHex: []};
      assert.doesNotThrow(() => run(proof, previous));
      changes[id](proof);
      assert.throws(() => run(proof, previous), {name: 'TypeError', message: error});
    });
});

test('a full tile restores from the unchanged artifact format, within its byte limit', () => {
  const item = accepted.get('entry-in-full-last-tile');
  const proof = proofOf(item);
  const artifact = bundle => Buffer.from(JSON.stringify({
    format: 'synthetic-one-partial-tile-proof-v1', entryIndex: proof.entryIndex,
    checkpointNoteBase64: proof.checkpointNoteBytes.toString('base64'),
    entryBundleBase64: bundle.toString('base64'),
    levelZeroTileBase64: proof.levelZeroTileBytes.toString('base64'),
    inclusionPathHex: proof.inclusionPathHex, consistencyPathHex: proof.consistencyPathHex,
  }), 'utf8');
  const restored = restoreSyntheticLogProofArtifact(artifact(proof.entryBundleBytes));
  assert.equal(run(restored, item.previous).currentSize, 512);
  const longEntries = frame(range(256, 512).map(() => Buffer.alloc(400)));
  assert.throws(() => restoreSyntheticLogProofArtifact(artifact(longEntries)),
    {message: 'Log proof artifact is empty or too long'});
});
