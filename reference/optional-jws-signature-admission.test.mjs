import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {prepareSyntheticCompactJws} from './optional-jws.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const admission = load('optional-jws-signature-admission.json');
const original = load('optional-jws.json');
const bytes = hex => Buffer.from(hex, 'hex');
const prepared = prepareSyntheticCompactJws(
  bytes(original.protectedHeaderUtf8Hex), bytes(original.payloadHex));
const key = bytes(original.publicKeySpkiDerHex);

function observedCompletion(input) {
  const Native = globalThis.Uint8Array;
  let copies = 0;
  globalThis.Uint8Array = class extends Native {
    constructor(...args) {
      if (args[0] === input || (args[0] === input.buffer &&
          args[1] === input.byteOffset && args[2] === input.byteLength)) copies++;
      super(...args);
    }
  };
  let completed;
  let error;
  try { completed = prepared.complete(input, key); }
  catch (caught) { error = caught; }
  finally { globalThis.Uint8Array = Native; }
  return {copies, completed, error};
}

test('only a 64-byte JWS signature reaches its private snapshot', () => {
  assert.equal(admission.exactHex, original.signatureHex);
  assert.equal(admission.sourceCompactSha256, original.compactSha256);
  const oversized = admission.oversizedOctetHex.repeat(admission.oversizedRepeatCount);
  assert.equal(createHash('sha256').update(bytes(oversized)).digest('hex'),
    admission.oversizedSha256);
  const exact = observedCompletion(bytes(admission.exactHex));
  assert.equal(exact.error, undefined);
  assert.ok(exact.copies > 0, 'the observer sees the accepted signature snapshot');
  assert.equal(exact.completed.sha256Imprint(), admission.sourceCompactSha256);
  assert.equal(exact.completed.serializedBytes().toString('ascii'), original.compactAscii);
  const sameWidthInvalid = observedCompletion(bytes(admission.sameWidthInvalidHex));
  assert.match(sameWidthInvalid.error?.message ?? '', /Signature does not verify/);
  assert.ok(sameWidthInvalid.copies > 0);
  for (const hex of [admission.shortHex, admission.longHex, oversized]) {
    const rejected = observedCompletion(bytes(hex));
    assert.match(rejected.error?.message ?? '', /Signature does not verify/);
    assert.equal(rejected.copies, 0, hex.length);
  }
  const shadowed = bytes(admission.longHex);
  Object.defineProperty(shadowed, 'length', {value: 64});
  Object.defineProperty(shadowed, 'byteLength', {value: 64});
  const rejected = observedCompletion(shadowed);
  assert.match(rejected.error?.message ?? '', /Signature does not verify/);
  assert.equal(rejected.copies, 0);
});

test('a growing signature view retains its admitted 64-byte source range', () => {
  const backing = new SharedArrayBuffer(64, {maxByteLength: 65});
  new Uint8Array(backing).set(bytes(admission.exactHex));
  const tracking = new Uint8Array(backing);
  const Native = globalThis.Uint8Array;
  let grew = false;
  globalThis.Uint8Array = class extends Native {
    constructor(...args) {
      if (!grew && (args[0] === tracking || args[0] === backing)) {
        backing.grow(65);
        grew = true;
      }
      super(...args);
    }
  };
  let completed;
  try { completed = prepared.complete(tracking, key); }
  finally { globalThis.Uint8Array = Native; }
  assert.equal(grew, true);
  assert.equal(backing.byteLength, 65);
  assert.equal(completed.sha256Imprint(), admission.sourceCompactSha256);
  assert.equal(completed.serializedBytes().toString('ascii'), original.compactAscii);
});

test('a shrinking signature view cannot create a partial retained signature', () => {
  const backing = new ArrayBuffer(64, {maxByteLength: 65});
  new Uint8Array(backing).set(bytes(admission.exactHex));
  const fixed = new Uint8Array(backing, 0, 64);
  const Native = globalThis.Uint8Array;
  let shrank = false;
  globalThis.Uint8Array = class extends Native {
    constructor(...args) {
      super(...args);
      if (!shrank && args[0] === backing) {
        backing.resize(63);
        shrank = true;
      }
    }
  };
  try {
    assert.throws(() => prepared.complete(fixed, key),
      /Signature changed during snapshot copy/);
  } finally { globalThis.Uint8Array = Native; }
  assert.equal(shrank, true);
});
