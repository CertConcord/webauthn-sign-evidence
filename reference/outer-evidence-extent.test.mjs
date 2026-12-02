import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {freezeSyntheticOuterEvidence} from './outer-evidence.mjs';

const load = path => JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf8'));
const jws = load('../vectors/optional-jws.json');
const response = load('../vectors/optional-jws-response.json');
const outer = load('../vectors/outer-evidence.json');
const extent = load('../vectors/outer-evidence-extent.json');
const bytes = {
  compactJws: Buffer.from(jws.compactAscii, 'ascii'),
  timestampRequest: Buffer.from(jws.timestampRequestDerHex, 'hex'),
  timestampResponse: Buffer.from(response.positiveResponseDerBase64, 'base64'),
  unverifiedLogArtifact: Buffer.from(outer.unverifiedLogArtifactHex, 'hex'),
};
const sha256 = value => createHash('sha256').update(value).digest('hex');
const base = freezeSyntheticOuterEvidence(bytes.compactJws, bytes.timestampRequest);
const withResponse = base.withTimestampResponse(bytes.timestampResponse);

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
  compactJws: input => freezeSyntheticOuterEvidence(input, bytes.timestampRequest)
    .compactJwsBytes(),
  timestampRequest: input => freezeSyntheticOuterEvidence(bytes.compactJws, input)
    .timestampRequestDerBytes(),
  timestampResponse: input => base.withTimestampResponse(input)
    .timestampResponseDerBytes(),
  unverifiedLogArtifact: input => withResponse.withUnverifiedLogArtifact(input)
    .unverifiedLogArtifactBytes(),
};

test('outer stages freeze each admitted native extent when backing grows', () => {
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

test('outer stages reject a shrinking view before retaining partial bytes', () => {
  for (const [name, consume] of Object.entries(stages)) {
    assert.throws(() => atSnapshotAllocation(bytes[name], 'shrink', consume),
      /changed during snapshot copy/, name);
  }
});

test('outer JWS admits only an offset view original range', () => {
  const original = bytes.compactJws;
  const backing = new SharedArrayBuffer(original.length + 4,
    {maxByteLength: original.length + 5});
  new Uint8Array(backing, 2, original.length).set(original);
  const view = new Uint8Array(backing, 2, original.length);
  Object.defineProperty(backing, 'byteLength', {
    get() { throw new Error('shadowed backing length must not be read'); },
  });
  const frozen = freezeSyntheticOuterEvidence(view, bytes.timestampRequest);
  backing.grow(original.length + 5);
  new Uint8Array(backing)[original.length + 4] = 0x41;
  assert.deepEqual(frozen.compactJwsBytes(), original);
  assert.equal(frozen.fingerprints().compactJwsSha256, extent.cases.compactJws.sha256);
});
