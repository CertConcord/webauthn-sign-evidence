import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {prepareSyntheticCompactJws} from './optional-jws.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const vector = load('optional-jws.json');
const extent = load('optional-jws-prepare-extent.json');
const payload = Buffer.from(vector.payloadHex, 'hex');
const header = Buffer.from(vector.protectedHeaderUtf8Hex, 'hex');
const signature = Buffer.from(vector.signatureHex, 'hex');
const key = Buffer.from(vector.publicKeySpkiDerHex, 'hex');

function withChangedBacking(field, kind) {
  const input = field === 'header' ? header : payload;
  const backing = kind === 'grow' ?
    new SharedArrayBuffer(input.length, {maxByteLength: input.length + 1}) :
    new ArrayBuffer(input.length, {maxByteLength: input.length + 1});
  new Uint8Array(backing).set(input);
  const tracking = new Uint8Array(backing);
  const Native = globalThis.Uint8Array;
  let changed = false;
  globalThis.Uint8Array = class extends Native {
    constructor(...args) {
      super(...args);
      if (!changed && args[0] === backing && args[1] === 0 &&
          args[2] === input.length) {
        if (kind === 'grow') {
          backing.grow(input.length + 1);
          new Native(backing)[input.length] = field === 'header' ? 0x20 : 0x41;
        } else {
          backing.resize(input.length - 1);
        }
        changed = true;
      }
    }
  };
  let prepared;
  let error;
  try { prepared = prepareSyntheticCompactJws(
    field === 'header' ? tracking : header,
    field === 'payload' ? tracking : payload); }
  catch (caught) { error = caught; }
  finally { globalThis.Uint8Array = Native; }
  assert.equal(changed, true, kind);
  return {prepared, error};
}

test('a growing payload keeps the exact original JWS signing input and imprint', () => {
  assert.equal(extent.originalPayloadHex, vector.payloadHex);
  assert.equal(extent.grownPayloadHex, vector.payloadHex + '41');
  assert.equal(extent.expectedOriginalCompactSha256, vector.compactSha256);
  const {prepared, error} = withChangedBacking('payload', 'grow');
  assert.equal(error, undefined);
  assert.equal(prepared.toBeSignedBytes().toString('ascii'), vector.signingInputAscii);
  const complete = prepared.complete(signature, key);
  assert.equal(complete.serializedBytes().toString('ascii'), vector.compactAscii);
  assert.equal(complete.sha256Imprint(), extent.expectedOriginalCompactSha256);
});

test('a shrinking payload cannot silently sign a shortened source', () => {
  assert.equal(extent.shortenedPayloadHex, vector.payloadHex.slice(0, -2));
  const {prepared, error} = withChangedBacking('payload', 'shrink');
  assert.equal(prepared, undefined);
  assert.match(error?.message ?? '', /payload changed during snapshot copy/);
});

test('a growing protected header keeps the admitted original bytes', () => {
  assert.equal(extent.originalHeaderHex, vector.protectedHeaderUtf8Hex);
  assert.equal(extent.grownHeaderHex, vector.protectedHeaderUtf8Hex + '20');
  const {prepared, error} = withChangedBacking('header', 'grow');
  assert.equal(error, undefined);
  assert.equal(prepared.toBeSignedBytes().toString('ascii'), vector.signingInputAscii);
  assert.equal(prepared.complete(signature, key).sha256Imprint(), vector.compactSha256);
});

test('a shrinking protected header cannot become a partial retained header', () => {
  const {prepared, error} = withChangedBacking('header', 'shrink');
  assert.equal(prepared, undefined);
  assert.match(error?.message ?? '', /protected header changed during snapshot copy/);
});

test('a genuine offset payload view retains its exact content', () => {
  const padded = Buffer.concat([Buffer.from('aabbcc', 'hex'), payload,
    Buffer.from('dd', 'hex')]);
  const subview = new Uint8Array(padded.buffer, padded.byteOffset + 3, payload.length);
  const prepared = prepareSyntheticCompactJws(header, subview);
  assert.equal(prepared.toBeSignedBytes().toString('ascii'), vector.signingInputAscii);
  assert.equal(prepared.complete(signature, key).sha256Imprint(), vector.compactSha256);
});
