import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {ed25519PublicKey, ed25519RawPublicKey} from './ed25519-public-key.mjs';
import {inspectSyntheticOperation} from './evidence.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const vector = load('ed25519-key-admission.json');
const record = load('operation-evidence.json');
const bytes = hex => Buffer.from(hex, 'hex');
const policy = {requireAttestation: false, requireUserPresence: false,
  requireUserVerification: false, requireAssociatedWebAuthnResult: false};

function observedRawKey(input) {
  const original = globalThis.Uint8Array;
  const backing = input.buffer;
  let snapshots = 0;
  globalThis.Uint8Array = class extends original {
    constructor(...args) {
      if (args[0] === input || args[0] === backing) snapshots++;
      super(...args);
    }
  };
  let key;
  let error;
  try { key = ed25519PublicKey(input, 'raw public key'); }
  catch (caught) { error = caught; }
  finally { globalThis.Uint8Array = original; }
  return {snapshots, key, error};
}

test('only the exact raw key reaches a private snapshot and the original point', () => {
  assert.equal(vector.rawKey.exactHex, record.keyGeneration.cosePublicKeyHex.slice(-64));
  const exact = observedRawKey(bytes(vector.rawKey.exactHex));
  assert.equal(exact.error, undefined);
  assert.ok(exact.snapshots > 0, 'the observer sees the accepted input snapshot');
  assert.equal(ed25519RawPublicKey(exact.key).toString('hex'), vector.rawKey.exactHex);
  for (const hex of [vector.rawKey.shortHex, vector.rawKey.longHex]) {
    const rejected = observedRawKey(bytes(hex));
    assert.match(rejected.error?.message ?? '', /raw public key must be 32 bytes/);
    assert.equal(rejected.snapshots, 0, hex);
  }
  const shadowed = bytes(vector.rawKey.longHex);
  Object.defineProperty(shadowed, 'length', {value: 32});
  assert.equal(shadowed.length, 32);
  assert.equal(shadowed.byteLength, 33);
  const rejected = observedRawKey(shadowed);
  assert.match(rejected.error?.message ?? '', /raw public key must be 32 bytes/);
  assert.equal(rejected.snapshots, 0);
});

test('a growing raw-key view retains the admitted 32-byte source range', () => {
  const backing = new SharedArrayBuffer(32, {maxByteLength: 33});
  new Uint8Array(backing).set(bytes(vector.rawKey.exactHex));
  const tracking = new Uint8Array(backing);
  const original = globalThis.Uint8Array;
  let grew = false;
  globalThis.Uint8Array = class extends original {
    constructor(...args) {
      if (!grew && (args[0] === tracking || args[0] === backing)) {
        backing.grow(33);
        grew = true;
      }
      super(...args);
    }
  };
  let key;
  try { key = ed25519PublicKey(tracking, 'raw public key'); }
  finally { globalThis.Uint8Array = original; }
  assert.equal(grew, true);
  assert.equal(backing.byteLength, 33);
  assert.equal(ed25519RawPublicKey(key).toString('hex'), vector.rawKey.exactHex);
});

function observedCoseKey(hex) {
  const input = structuredClone(record);
  input.keyGeneration.cosePublicKeyHex = hex;
  const original = Buffer.from;
  let decodes = 0;
  Buffer.from = function (...args) {
    if (args[0] === hex && args[1] === 'hex') decodes++;
    return original.apply(this, args);
  };
  let result;
  let error;
  try { result = inspectSyntheticOperation(input, policy); }
  catch (caught) { error = caught; }
  finally { Buffer.from = original; }
  return {decodes, result, error};
}

test('synthetic COSE_Key shape is checked before decoding its hex bytes', () => {
  assert.equal(vector.syntheticCoseKey.exactHex, record.keyGeneration.cosePublicKeyHex);
  const oversizedHex = vector.oversizedHex.octetHex.repeat(vector.oversizedHex.repeatCount);
  assert.equal(createHash('sha256').update(bytes(oversizedHex)).digest('hex'),
    vector.oversizedHex.sha256);
  const exact = observedCoseKey(vector.syntheticCoseKey.exactHex);
  assert.equal(exact.error, undefined);
  assert.equal(exact.decodes, 1, 'the observer sees the accepted key decode');
  assert.deepEqual(exact.result, {signatureMathValid: true,
    policySatisfied: true, unmetEvidence: [], classicalSignatures: [listedSignature]});
  for (const hex of [vector.syntheticCoseKey.shortHex,
                     vector.syntheticCoseKey.longHex,
                     oversizedHex]) {
    const rejected = observedCoseKey(hex);
    assert.match(rejected.error?.message ?? '', /Unexpected synthetic COSE_Key shape/);
    assert.equal(rejected.decodes, 0, hex.length);
  }
  const nonLowercase = observedCoseKey(vector.syntheticCoseKey.nonLowercaseHex);
  assert.match(nonLowercase.error?.message ?? '', /Expected nonempty lowercase octet hex/);
  assert.equal(nonLowercase.decodes, 0);
});

const listedSignature = {algorithm: 'ed25519', role: 'sign-extension-operation',
  signatureHash: createHash('sha256').update(bytes(record.signingOperation.signatureHex))
    .digest('hex')};

function observedSignature(signatureHex, requiredPolicy = policy, tbsHex) {
  const input = structuredClone(record);
  input.signingOperation.signatureHex = signatureHex;
  if (tbsHex !== undefined) input.signingOperation.tbsHex = tbsHex;
  const original = Buffer.from;
  let decodes = 0;
  Buffer.from = function (...args) {
    if (args[0] === signatureHex && args[1] === 'hex') decodes++;
    return original.apply(this, args);
  };
  let result;
  let error;
  try { result = inspectSyntheticOperation(input, requiredPolicy); }
  catch (caught) { error = caught; }
  finally { Buffer.from = original; }
  return {decodes, result, error};
}

test('only a 64-byte synthetic signature reaches hex decoding and verification', () => {
  const signature = vector.syntheticSignature;
  assert.equal(signature.exactHex, record.signingOperation.signatureHex);
  const oversizedHex = vector.oversizedHex.octetHex.repeat(vector.oversizedHex.repeatCount);
  const exact = observedSignature(signature.exactHex);
  assert.equal(exact.error, undefined);
  assert.equal(exact.decodes, 1, 'the observer sees the admitted signature decode');
  assert.deepEqual(exact.result, {signatureMathValid: true,
    policySatisfied: true, unmetEvidence: [], classicalSignatures: [listedSignature]});

  const sameWidthInvalid = observedSignature(signature.sameWidthInvalidHex);
  assert.equal(sameWidthInvalid.error, undefined);
  assert.equal(sameWidthInvalid.decodes, 1);
  assert.equal(sameWidthInvalid.result.signatureMathValid, false);
  for (const hex of [signature.shortHex, signature.longHex, oversizedHex]) {
    const observed = observedSignature(hex);
    assert.equal(observed.error, undefined);
    assert.equal(observed.decodes, 0, hex.length);
    assert.deepEqual(observed.result, {signatureMathValid: false,
      policySatisfied: true, unmetEvidence: [], classicalSignatures: []});
  }
});

test('signature preflight preserves syntax, TBS and independent policy checks', () => {
  const signature = vector.syntheticSignature;
  for (const invalid of ['', 'ab0', 'AB', 42]) {
    const observed = observedSignature(invalid);
    assert.match(observed.error?.message ?? '', /Expected nonempty lowercase octet hex/);
    assert.equal(observed.decodes, 0);
  }
  const invalidTbs = observedSignature(signature.shortHex, policy, 'AB');
  assert.match(invalidTbs.error?.message ?? '', /Expected nonempty lowercase octet hex/);
  assert.equal(invalidTbs.decodes, 0);
  const required = {...policy, requireAttestation: true};
  const unmet = observedSignature(signature.shortHex, required);
  assert.equal(unmet.error, undefined);
  assert.deepEqual(unmet.result, {signatureMathValid: false,
    policySatisfied: false, unmetEvidence: ['attestationVerified'],
    classicalSignatures: []});
});
