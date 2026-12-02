import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {ed25519SpkiPublicKey} from './ed25519-public-key.mjs';
import {prepareSyntheticCompactJws} from './optional-jws.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const jws = load('optional-jws.json');
const boundary = load('optional-jws-spki-boundary.json');
const bytes = hex => Buffer.from(hex, 'hex');
const prepared = prepareSyntheticCompactJws(bytes(jws.protectedHeaderUtf8Hex), bytes(jws.payloadHex));
const signature = bytes(jws.signatureHex);

test('complete admits the exact canonical Ed25519 SPKI and retains the original imprint', () => {
  assert.equal(boundary.canonicalSpkiDerHex, jws.publicKeySpkiDerHex);
  assert.equal(boundary.canonicalCompactSha256, jws.compactSha256);
  const completed = prepared.complete(signature, bytes(boundary.canonicalSpkiDerHex));
  assert.equal(completed.serializedBytes().toString('ascii'), jws.compactAscii);
  assert.equal(completed.sha256Imprint(), boundary.canonicalCompactSha256);
});

test('complete rejects alternate SPKI byte encodings before using their parsed key', () => {
  assert.equal(new Set(boundary.rejected.map(item => item.id)).size, boundary.rejected.length);
  for (const item of boundary.rejected) {
    const der = bytes(item.spkiDerHex);
    assert.equal(der.toString('hex'), item.spkiDerHex, item.id);
    assert.throws(() => prepared.complete(signature, der),
      /public key must be exact Ed25519 SPKI DER/, item.id);
  }
});

test('SPKI admission uses intrinsic byte extent even when the visible length is shadowed', () => {
  const oversized = bytes(boundary.rejected[0].spkiDerHex);
  Object.defineProperty(oversized, 'length', {value: 44});
  assert.equal(oversized.length, 44);
  assert.equal(oversized.byteLength, 45);
  assert.throws(() => ed25519SpkiPublicKey(oversized, 'public key'),
    /public key must be exact Ed25519 SPKI DER/);
});
