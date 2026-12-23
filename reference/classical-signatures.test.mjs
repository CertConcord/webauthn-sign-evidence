import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {inspectSyntheticOperation} from './evidence.mjs';
import {verifySyntheticTiledLogProof} from './log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const record = load('operation-evidence.json');
const assertion = load('assertion-shape.json');
const logVector = load('log-proof.json');
const edPolicy = load('log-test-policy.json');
const mlDsa = load('log-ml-dsa-87-checkpoint.json');
const jws = Buffer.from(load('optional-jws.json').compactAscii, 'ascii');
const decode = value => Buffer.from(value, 'base64');
const sha = value => createHash('sha256').update(value).digest('hex');
const policy = Object.freeze({requireAttestation: false, requireUserPresence: false,
  requireUserVerification: false, requireAssociatedWebAuthnResult: false});

function proof(checkpointBase64) {
  const base = logVector.proof;
  return {entryIndex: base.entryIndex, checkpointNoteBytes: decode(checkpointBase64),
    entryBundleBytes: decode(base.entryBundleBase64),
    levelZeroTileBytes: decode(base.levelZeroTileBase64),
    inclusionPathHex: base.inclusionPathHex, consistencyPathHex: base.consistencyPathHex};
}

// The 64-byte Ed25519 signature of the single signature line, after its key ID.
function noteSignature(noteBase64) {
  const text = decode(noteBase64).toString('utf8');
  const line = text.slice(text.lastIndexOf('\n\n') + 2, -1);
  const signature = Buffer.from(line.slice(line.lastIndexOf(' ') + 1), 'base64');
  assert.equal(signature.length, 68);
  return signature.subarray(4);
}

test('a verified sign-extension signature is listed as a classical signature', () => {
  const result = inspectSyntheticOperation(record, policy);
  assert.equal(result.signatureMathValid, true);
  assert.deepEqual(result.classicalSignatures, [{algorithm: 'ed25519',
    role: 'sign-extension-operation',
    signatureHash: sha(Buffer.from(record.signingOperation.signatureHex, 'hex'))}]);
  assert.notEqual(result.classicalSignatures[0].signatureHash,
    sha(Buffer.from(record.signingOperation.tbsHex, 'hex')));
  assert(Object.isFrozen(result.classicalSignatures));
  assert(Object.isFrozen(result.classicalSignatures[0]));
});

test('an unverified sign-extension signature is not listed', () => {
  const substituted = structuredClone(record);
  substituted.signingOperation.signatureHex = assertion.assertionSignatureHex;
  const tampered = structuredClone(record);
  const flipped = Buffer.from(tampered.signingOperation.signatureHex, 'hex');
  flipped[0] ^= 1;
  tampered.signingOperation.signatureHex = flipped.toString('hex');
  for (const input of [substituted, tampered]) {
    const result = inspectSyntheticOperation(input, policy);
    assert.equal(result.signatureMathValid, false);
    assert.deepEqual(result.classicalSignatures, []);
    assert(Object.isFrozen(result.classicalSignatures));
  }
});

test('external-log Ed25519 checkpoint signatures are listed for the deadline check', () => {
  const trust = {origin: edPolicy.origin, keyName: edPolicy.keyName,
    keyIdHex: edPolicy.keyIdHex, publicKeyRawHex: edPolicy.publicKeyRawHex,
    previousCheckpointNoteBytes: decode(edPolicy.previousCheckpointBase64)};
  const expected = [edPolicy.previousCheckpointBase64, logVector.proof.checkpointNoteBase64]
    .map(note => ({algorithm: 'ed25519', role: 'log-checkpoint',
      signatureHash: sha(noteSignature(note))}));
  for (const policyForm of [trust, {...trust, signatureScheme: 'ed25519-external'}]) {
    const result = verifySyntheticTiledLogProof(jws, proof(logVector.proof.checkpointNoteBase64),
      policyForm);
    assert.deepEqual(result.classicalSignatures, expected);
    assert(Object.isFrozen(result.classicalSignatures));
    assert(result.classicalSignatures.every(Object.isFrozen));
  }
});

test('ML-DSA-87 self-operated checkpoints list no classical signature', () => {
  const result = verifySyntheticTiledLogProof(jws, proof(mlDsa.currentCheckpointBase64), {
    signatureScheme: 'ml-dsa-87', origin: mlDsa.origin, keyName: mlDsa.keyName,
    keyIdHex: mlDsa.keyIdHex, publicKeyRawHex: mlDsa.publicKeyRawHex, at: mlDsa.at,
    previousCheckpointNoteBytes: decode(mlDsa.previousCheckpointBase64)});
  assert.equal('classicalSignatures' in result, false);
});
