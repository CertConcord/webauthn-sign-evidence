import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {syntheticJwsLogEntry} from './log-proof.mjs';

const load = path => JSON.parse(readFileSync(new URL(path, import.meta.url), 'utf8'));
const jws = load('../vectors/optional-jws.json');
const log = load('../vectors/log-proof.json');
const extent = load('../vectors/log-entry-jws-extent.json');
const original = Buffer.from(jws.compactAscii, 'ascii');
const sha256 = value => createHash('sha256').update(value).digest('hex');

function atJwsAllocation(change) {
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
        new Uint8Array(backing)[length] = 0x41;
      } else backing.resize(length - 1);
    }
    return nativeAlloc.call(this, size, ...args);
  };
  try {
    let entry;
    let error;
    try { entry = syntheticJwsLogEntry(input); }
    catch (caught) { error = caught; }
    assert.equal(changed, true, 'the admitted JWS allocation must be observed');
    if (error) throw error;
    return entry;
  } finally {
    Buffer.alloc = nativeAlloc;
  }
}

test('growing JWS source retains original labeled log entry and digest', () => {
  assert.equal(original.length, extent.inputLength);
  assert.equal(sha256(original), extent.inputSha256);
  assert.equal(extent.entryHex, log.entryHex);
  const entry = atJwsAllocation('grow');
  assert.equal(entry.toString('hex'), extent.entryHex);
  assert.equal(sha256(entry), extent.entrySha256);
  assert.equal(sha256(entry), log.entrySha256);
  assert.notEqual(sha256(entry), extent.legacyCopyEntrySha256.grow);
  assert.equal(entry.byteOffset, 0);
  assert.equal(entry.buffer.byteLength, entry.length);
});

test('shrinking JWS source cannot produce a labeled entry from partial bytes', () => {
  assert.throws(() => atJwsAllocation('shrink'), /changed during snapshot copy/);
});

test('offset JWS view keeps the original entry with shadowed backing length', () => {
  const backing = new SharedArrayBuffer(original.length + 4);
  new Uint8Array(backing, 2, original.length).set(original);
  const view = new Uint8Array(backing, 2, original.length);
  Object.defineProperty(backing, 'byteLength', {
    get() { throw new Error('shadowed backing length must not be read'); },
  });
  assert.equal(syntheticJwsLogEntry(view).toString('hex'), extent.entryHex);
});
