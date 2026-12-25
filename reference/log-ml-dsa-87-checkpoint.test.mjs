import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {MLDSA87_PRIVATE_SIGNATURE_TYPE_HEX, mlDsa87SignedNoteKeyId,
  verifySyntheticTiledLogProof} from './log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('log-ml-dsa-87-checkpoint.json');
const logVector = load('log-proof.json');
const edPolicy = load('log-test-policy.json');
const jws = Buffer.from(load('optional-jws.json').compactAscii, 'ascii');
const decode = value => Buffer.from(value, 'base64');
const sha = value => createHash('sha256').update(value).digest('hex');

function policy(overrides = {}) {
  return {
    signatureScheme: 'ml-dsa-87', origin: vector.origin, keyName: vector.keyName,
    keyIdHex: vector.keyIdHex, publicKeyRawHex: vector.publicKeyRawHex, at: vector.at,
    previousCheckpointNoteBytes: decode(vector.previousCheckpointBase64), ...overrides,
  };
}

function proof(checkpoint = vector.currentCheckpointBase64) {
  const base = logVector.proof;
  return {
    entryIndex: base.entryIndex,
    checkpointNoteBytes: decode(checkpoint),
    entryBundleBytes: decode(base.entryBundleBase64),
    levelZeroTileBytes: decode(base.levelZeroTileBase64),
    inclusionPathHex: base.inclusionPathHex,
    consistencyPathHex: base.consistencyPathHex,
  };
}

// Rewrite the single signature line of a note with a transformed signature.
function withSignature(noteBase64, transform) {
  const text = decode(noteBase64).toString('utf8');
  const split = text.lastIndexOf('\n\n');
  const [prefix, encoded] = text.slice(split + 2, -1).split(/ (?=[^ ]+$)/);
  const signature = transform(Buffer.from(encoded, 'base64'));
  return Buffer.from(`${text.slice(0, split + 2)}${prefix} ${signature.toString('base64')}\n`,
    'utf8').toString('base64');
}

function withBody(noteBase64, transform) {
  const text = decode(noteBase64).toString('utf8');
  const split = text.lastIndexOf('\n\n');
  return Buffer.from(transform(text.slice(0, split + 1)) + text.slice(split + 1), 'utf8')
    .toString('base64');
}

test('a self-operated ML-DSA-87 log checkpoint verifies the JWS entry proof', () => {
  const result = verifySyntheticTiledLogProof(jws, proof(), policy());
  assert.equal(result.currentSize, 5);
  assert.equal(result.previousSize, 3);
  assert.equal(result.entrySha256, logVector.entrySha256);
  assert.equal(result.leafSha256, logVector.leafSha256);
  assert.equal(result.checkpointTimestamp, vector.currentTimestamp);
  assert.equal(result.previousCheckpointTimestamp, vector.previousTimestamp);
  assert.equal(result.checkpointSha256, sha(decode(vector.currentCheckpointBase64)));
});

test('the Ed25519 external-log path keeps its result shape', () => {
  const base = logVector.proof;
  const edProof = {entryIndex: base.entryIndex,
    checkpointNoteBytes: decode(base.checkpointNoteBase64),
    entryBundleBytes: decode(base.entryBundleBase64),
    levelZeroTileBytes: decode(base.levelZeroTileBase64),
    inclusionPathHex: base.inclusionPathHex, consistencyPathHex: base.consistencyPathHex};
  const edTrust = {origin: edPolicy.origin, keyName: edPolicy.keyName,
    keyIdHex: edPolicy.keyIdHex, publicKeyRawHex: edPolicy.publicKeyRawHex,
    previousCheckpointNoteBytes: decode(edPolicy.previousCheckpointBase64)};
  const implicit = verifySyntheticTiledLogProof(jws, edProof, edTrust);
  const explicit = verifySyntheticTiledLogProof(jws, edProof,
    {...edTrust, signatureScheme: 'ed25519-external'});
  assert.deepEqual(explicit, implicit);
  assert.equal('checkpointTimestamp' in implicit, false);
  assert.throws(() => verifySyntheticTiledLogProof(jws, edProof,
    {...edTrust, signatureScheme: 'ed448'}), /Unsupported log signature scheme/);
});

test('the key ID derives from name, 0xff private type and raw key, matching Tlog', () => {
  assert.equal(MLDSA87_PRIVATE_SIGNATURE_TYPE_HEX, vector.signatureTypeHex);
  assert.equal(Buffer.from(vector.signatureTypeHex, 'hex').toString('latin1'),
    '\xffcertconcord/tlog-ml-dsa-87/v1');
  const raw = Buffer.from(vector.publicKeyRawHex, 'hex');
  assert.equal(raw.length, 2592);
  assert.equal(sha(raw), vector.publicKeyRawSha256);
  assert.equal(mlDsa87SignedNoteKeyId(vector.origin, raw).toString('hex'), vector.keyIdHex);
  const [name, keyId, ...rest] = vector.tlogKeyIdCrossCheck.verifierKey.split('+');
  const material = rest.join('+');
  const typed = Buffer.from(material, 'base64');
  const type = Buffer.from(MLDSA87_PRIVATE_SIGNATURE_TYPE_HEX, 'hex');
  assert.deepEqual(typed.subarray(0, type.length), type);
  assert.equal(name, vector.tlogKeyIdCrossCheck.name);
  assert.equal(keyId, vector.tlogKeyIdCrossCheck.keyIdHex);
  assert.equal(mlDsa87SignedNoteKeyId(name, typed.subarray(type.length)).toString('hex'),
    'b17d2cf0');
});

test('a configured key ID that is not derived from the key is rejected', () => {
  assert.throws(() => verifySyntheticTiledLogProof(jws, proof(),
    policy({keyIdHex: '01020304'})), /not derived from name, type and key/);
});

test('the log key name must equal the origin', () => {
  assert.throws(() => verifySyntheticTiledLogProof(jws, proof(),
    policy({keyName: 'example.invalid/other-cosigner'})), /key name must equal the log origin/);
});

test('a nonempty extension line voids the ML-DSA-87 signature', () => {
  const extended = withBody(vector.currentCheckpointBase64,
    text => `${text}example.invalid/extension unsigned claim\n`);
  assert.throws(() => verifySyntheticTiledLogProof(jws, proof(extended), policy()),
    /No trusted checkpoint signature/);
  const extendedPrevious = withBody(vector.previousCheckpointBase64,
    text => `${text}example.invalid/extension unsigned claim\n`);
  assert.throws(() => verifySyntheticTiledLogProof(jws, proof(),
    policy({previousCheckpointNoteBytes: decode(extendedPrevious)})),
  /No trusted checkpoint signature/);
});

test('signature lengths other than 4 + 8 + 4627 bytes are rejected', () => {
  for (const transform of [value => value.subarray(0, -1),
    value => Buffer.concat([value, Buffer.from([0])])]) {
    const changed = withSignature(vector.currentCheckpointBase64, transform);
    assert.throws(() => verifySyntheticTiledLogProof(jws, proof(changed), policy()),
      /Invalid trusted checkpoint signature/);
  }
});

test('changed timestamp, root or size fails the CosignedSubtree signature', () => {
  const timestamp = withSignature(vector.currentCheckpointBase64, value => {
    const copy = Buffer.from(value);
    copy[11] ^= 1;
    return copy;
  });
  assert.throws(() => verifySyntheticTiledLogProof(jws, proof(timestamp), policy()),
    /Invalid trusted checkpoint signature/);
  const signatureByte = withSignature(vector.currentCheckpointBase64, value => {
    const copy = Buffer.from(value);
    copy[copy.length - 1] ^= 1;
    return copy;
  });
  assert.throws(() => verifySyntheticTiledLogProof(jws, proof(signatureByte), policy()),
    /Invalid trusted checkpoint signature/);
  const root = withBody(vector.currentCheckpointBase64, text => {
    const lines = text.split('\n');
    const bytes = Buffer.from(lines[2], 'base64');
    bytes[0] ^= 1;
    lines[2] = bytes.toString('base64');
    return lines.join('\n');
  });
  assert.throws(() => verifySyntheticTiledLogProof(jws, proof(root), policy()),
    /Invalid trusted checkpoint signature/);
  const size = withBody(vector.previousCheckpointBase64, text => text.replace(/\n3\n/, '\n4\n'));
  assert.throws(() => verifySyntheticTiledLogProof(jws, proof(),
    policy({previousCheckpointNoteBytes: decode(size)})), /Invalid trusted checkpoint signature/);
});

test('a zero or future timestamp is rejected; the skew edge is accepted', () => {
  assert.throws(() => verifySyntheticTiledLogProof(jws,
    proof(vector.zeroTimestampCheckpointBase64), policy()), /timestamp is zero/);
  assert.throws(() => verifySyntheticTiledLogProof(jws,
    proof(vector.futureCheckpointBase64), policy()), /timestamp is in the future/);
  const edge = verifySyntheticTiledLogProof(jws,
    proof(vector.edgeFutureCheckpointBase64), policy());
  assert.equal(edge.checkpointTimestamp, String(vector.at + 30));
  assert.throws(() => verifySyntheticTiledLogProof(jws,
    proof(vector.edgeFutureCheckpointBase64), policy({maxFutureSkew: 29})),
  /timestamp is in the future/);
  assert.equal(verifySyntheticTiledLogProof(jws, proof(vector.futureCheckpointBase64),
    policy({maxFutureSkew: 31})).checkpointTimestamp, String(vector.at + 31));
});

test('the policy time is required and the skew must be a nonnegative integer', () => {
  for (const at of [undefined, -1, 1.5, '1796000000', 2 ** 53])
    assert.throws(() => verifySyntheticTiledLogProof(jws, proof(), policy({at})),
      /requires a nonnegative integer time/);
  for (const maxFutureSkew of [-1, 0.5, '30', null, 2 ** 53])
    assert.throws(() => verifySyntheticTiledLogProof(jws, proof(), policy({maxFutureSkew})),
      /future skew must be a nonnegative integer/);
  assert.equal(verifySyntheticTiledLogProof(jws, proof(), policy({maxFutureSkew: 0}))
    .currentSize, 5);
  assert.equal(verifySyntheticTiledLogProof(jws, proof(), policy({at: Number.MAX_SAFE_INTEGER}))
    .currentSize, 5);
});

test('an Ed25519 signature line or key does not satisfy an ML-DSA-87 policy', () => {
  assert.throws(() => verifySyntheticTiledLogProof(jws,
    proof(vector.ed25519OnlyCheckpointBase64), policy()), /No trusted checkpoint signature/);
  assert.throws(() => verifySyntheticTiledLogProof(jws, proof(),
    policy({publicKeyRawHex: vector.ed25519PublicKeyRawHex})),
  /must be 2592 raw bytes/);
});
