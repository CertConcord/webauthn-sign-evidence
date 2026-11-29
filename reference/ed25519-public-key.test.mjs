import test from 'node:test';
import assert from 'node:assert/strict';
import {createPublicKey, diffieHellman, generateKeyPairSync, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {ed25519PublicKey, ed25519RawPublicKey} from './ed25519-public-key.mjs';
import {inspectSyntheticOperation} from './evidence.mjs';
import {verifySyntheticTiledLogProof} from './log-proof.mjs';
import {prepareSyntheticCompactJws} from './optional-jws.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('ed25519-public-key-boundary.json');
const jwsVector = load('optional-jws.json');
const record = load('operation-evidence.json');
const policyVector = load('log-test-policy.json');
const logVector = load('log-proof.json');
const bytes = hex => Buffer.from(hex, 'hex');
const edSpki = raw => Buffer.concat([bytes('302a300506032b6570032100'), raw]);
const nodeKey = raw => createPublicKey({key: edSpki(raw), format: 'der', type: 'spki'});
const header = bytes(jwsVector.protectedHeaderUtf8Hex);
const anySignature = bytes(vector.anyInputSignature.signatureHex);
const signingInputs = [jwsVector.payloadHex, vector.anyInputSignature.alternatePayloadHex]
  .map(payload => prepareSyntheticCompactJws(header, bytes(payload)).toBeSignedBytes());

// Independent oracle: the Montgomery form of a small-order point yields an all-zero X25519 output.
function x25519RejectsBirationalImage(raw) {
  const p = 2n ** 255n - 19n;
  let y = 0n;
  for (let index = 31; index >= 0; index--) y = (y << 8n) | BigInt(raw[index]);
  y &= (1n << 255n) - 1n;
  const power = (base, exponent) => {
    let result = 1n;
    for (let factor = base % p, rest = exponent; rest > 0n; rest >>= 1n) {
      if (rest & 1n) result = result * factor % p;
      factor = factor * factor % p;
    }
    return result;
  };
  let u = (1n + y) * power(((1n - y) % p + p) % p, p - 2n) % p;
  const encoded = Buffer.alloc(32);
  for (let index = 0; index < 32; index++, u >>= 8n) encoded[index] = Number(u & 255n);
  const publicKey = createPublicKey({key: Buffer.concat([bytes('302a300506032b656e032100'), encoded]),
    format: 'der', type: 'spki'});
  const {privateKey} = generateKeyPairSync('x25519');
  try {
    diffieHellman({privateKey, publicKey});
    return false;
  } catch {
    return true;
  }
}

test('all eight small-order encodings import into Node yet fail the key check', () => {
  assert.deepEqual(vector.smallOrderPoints.map(item => item.order).sort(),
    [1, 2, 4, 4, 8, 8, 8, 8]);
  assert.equal(new Set(vector.smallOrderPoints.map(item => item.publicKeyHex)).size, 8);
  for (const {publicKeyHex, order} of vector.smallOrderPoints) {
    const raw = bytes(publicKeyHex);
    assert.equal(nodeKey(raw).asymmetricKeyType, 'ed25519');
    if (order > 1) assert.equal(x25519RejectsBirationalImage(raw), true, publicKeyHex);
    assert.throws(() => ed25519PublicKey(raw, 'test key'), /test key has small order/);
  }
});

test('noncanonical and off-curve encodings import into Node yet fail the key check', () => {
  for (const {publicKeyHex} of [...vector.nonCanonicalEncodings, ...vector.notOnCurve]) {
    const raw = bytes(publicKeyHex);
    assert.equal(nodeKey(raw).asymmetricKeyType, 'ed25519');
    assert.throws(() => ed25519PublicKey(raw, 'test key'),
      /test key is not a canonical Ed25519 point/);
  }
});

test('identity keys fail the key check whatever the runtime verifier decides', () => {
  assert.notDeepEqual(signingInputs[0], signingInputs[1]);
  const observed = vector.anyInputSignature.observedRuntimeVerification
    .find(item => item.openssl === process.versions.openssl);
  for (const hex of vector.anyInputSignature.identityEncodingsHex) {
    const raw = bytes(hex);
    const results = signingInputs.map(input => verify(null, input, nodeKey(raw), anySignature));
    assert.equal(results[0], results[1], hex);
    if (observed) assert.equal(results[0], observed.acceptsUnrelatedInputs, hex);
    assert.deepEqual(ed25519RawPublicKey(nodeKey(raw)), raw);
    for (const payload of [jwsVector.payloadHex, vector.anyInputSignature.alternatePayloadHex])
      assert.throws(() => prepareSyntheticCompactJws(header, bytes(payload))
        .complete(anySignature, edSpki(raw)), /public key (?:has small order|is not a canonical)/);
  }
});

test('operation evidence rejects a recorded identity key instead of reporting valid math', () => {
  const prefix = record.keyGeneration.cosePublicKeyHex.slice(0, -64);
  for (const hex of vector.anyInputSignature.identityEncodingsHex) {
    for (const tbsHex of [record.signingOperation.tbsHex, '00', 'ff'.repeat(40)]) {
      const forged = structuredClone(record);
      forged.keyGeneration.cosePublicKeyHex = prefix + hex;
      forged.signingOperation.tbsHex = tbsHex;
      forged.signingOperation.signatureHex = vector.anyInputSignature.signatureHex;
      assert.throws(() => inspectSyntheticOperation(forged, {
        requireAttestation: false, requireUserPresence: false,
        requireUserVerification: false, requireAssociatedWebAuthnResult: false,
      }), /synthetic COSE_Key public key (?:has small order|is not a canonical)/);
    }
  }
});

test('log trust policy rejects an identity key before reading checkpoint signatures', () => {
  const policy = {
    origin: policyVector.origin, keyName: policyVector.keyName, keyIdHex: policyVector.keyIdHex,
    publicKeyRawHex: vector.anyInputSignature.identityEncodingsHex[0],
    previousCheckpointNoteBytes: Buffer.from(policyVector.previousCheckpointBase64, 'base64'),
  };
  const proof = {
    entryIndex: logVector.proof.entryIndex,
    checkpointNoteBytes: Buffer.from(logVector.proof.checkpointNoteBase64, 'base64'),
    entryBundleBytes: Buffer.from(logVector.proof.entryBundleBase64, 'base64'),
    levelZeroTileBytes: Buffer.from(logVector.proof.levelZeroTileBase64, 'base64'),
    inclusionPathHex: [...logVector.proof.inclusionPathHex],
    consistencyPathHex: [...logVector.proof.consistencyPathHex],
  };
  assert.throws(() => verifySyntheticTiledLogProof(Buffer.from(jwsVector.compactAscii, 'ascii'),
    proof, policy), /trusted log public key has small order/);
});

test('fixture keys and freshly generated keys pass the key check unchanged', () => {
  const fixtures = [jwsVector.publicKeySpkiDerHex.slice(-64), policyVector.publicKeyRawHex,
    record.keyGeneration.cosePublicKeyHex.slice(-64)];
  for (let count = 0; count < 16; count++)
    fixtures.push(ed25519RawPublicKey(generateKeyPairSync('ed25519').publicKey).toString('hex'));
  for (const hex of fixtures) {
    const key = ed25519PublicKey(bytes(hex), 'fixture key');
    assert.equal(ed25519RawPublicKey(key).toString('hex'), hex);
  }
});

test('key check accepts native byte views and rejects other shapes', () => {
  const raw = bytes(policyVector.publicKeyRawHex);
  const padded = new Uint8Array(40);
  padded.set(raw, 4);
  assert.equal(ed25519RawPublicKey(ed25519PublicKey(padded.subarray(4, 36), 'view'))
    .toString('hex'), policyVector.publicKeyRawHex);
  assert.throws(() => ed25519PublicKey(policyVector.publicKeyRawHex, 'text'),
    /text must be native bytes/);
  assert.throws(() => ed25519PublicKey(raw.subarray(1), 'short'), /short must be 32 bytes/);
  assert.throws(() => ed25519PublicKey(new Uint16Array(16), 'wide'), /wide must be native bytes/);
});
