import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {freezeSyntheticLaterTimestampTarget} from './later-timestamp.mjs';

const load = path => JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf8'));
const vector = load('../vectors/later-timestamp.json');
const extent = load('../vectors/later-timestamp-extent.json');
const bytes = {
  outerSnapshot: Buffer.from(vector.frozenOuterSnapshotBase64, 'base64'),
  laterRequest: Buffer.from(vector.laterRequestDerBase64, 'base64'),
  laterResponse: Buffer.from(vector.laterResponseDerBase64, 'base64'),
};
const sha256 = value => createHash('sha256').update(value).digest('hex');
const target = freezeSyntheticLaterTimestampTarget(bytes.outerSnapshot);
const withRequest = target.withLaterRequestDer(bytes.laterRequest);

function atSnapshotAllocation(original, change, consume) {
  const length = original.length;
  const backing = change === 'grow' ?
    new SharedArrayBuffer(length, {maxByteLength: length + 1}) :
    new ArrayBuffer(length, {maxByteLength: length + 1});
  new Uint8Array(backing).set(original);
  const input = new Uint8Array(backing);
  const nativeAlloc = Buffer.alloc;
  let changed = false;
  Buffer.alloc = function(size, ...args) {
    if (!changed && size === length) {
      changed = true;
      if (change === 'grow') {
        backing.grow(length + 1);
        new Uint8Array(backing)[length] = parseInt(extent.growthByteHex, 16);
      } else backing.resize(length - 1);
    }
    return nativeAlloc.call(this, size, ...args);
  };
  try {
    let result;
    let error;
    try { result = consume(input); }
    catch (caught) { error = caught; }
    assert.equal(changed, true, 'the admitted snapshot allocation must be observed');
    if (error) throw error;
    return result;
  } finally {
    Buffer.alloc = nativeAlloc;
  }
}

const stages = {
  outerSnapshot: input => freezeSyntheticLaterTimestampTarget(input)
    .targetSnapshotBytes(),
  laterRequest: input => target.withLaterRequestDer(input).laterRequestDerBytes(),
  laterResponse: input => withRequest.withLaterResponseDer(input)
    .laterResponseDerBytes(),
};

test('later record stages freeze each admitted native extent when backing grows', () => {
  for (const [name, consume] of Object.entries(stages)) {
    const original = bytes[name];
    assert.equal(original.length, extent.cases[name].length);
    assert.equal(sha256(original), extent.cases[name].sha256);
    const retained = atSnapshotAllocation(original, 'grow', consume);
    assert.deepEqual(retained, original, name);
    assert.equal(sha256(retained), extent.cases[name].sha256, name);
    assert.equal(retained.byteOffset, 0);
    assert.equal(retained.buffer.byteLength, retained.length);
  }
});

test('later record stages reject a shrinking view before retaining partial bytes', () => {
  for (const [name, consume] of Object.entries(stages)) {
    assert.throws(() => atSnapshotAllocation(bytes[name], 'shrink', consume),
      /changed during snapshot copy/, name);
  }
});

test('later target admits the exact snapshot from a shadowed offset view', () => {
  const original = bytes.outerSnapshot;
  const backing = new SharedArrayBuffer(original.length + 4);
  new Uint8Array(backing, 2, original.length).set(original);
  const view = new Uint8Array(backing, 2, original.length);
  Object.defineProperty(backing, 'byteLength', {
    get() { throw new Error('shadowed backing length must not be read'); },
  });
  const frozen = freezeSyntheticLaterTimestampTarget(view);
  assert.deepEqual(frozen.targetSnapshotBytes(), original);
  assert.equal(frozen.targetSha256(), extent.cases.outerSnapshot.sha256);
});
