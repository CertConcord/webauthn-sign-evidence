// Shared by the tests that decide on the time of a log checkpoint.
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {readOperationRecord} from './covered-record.mjs';
import {inspectSyntheticOperation} from './evidence.mjs';
import {utcMicros} from './fixed-timestamp-token.mjs';
import {readJws} from './jws-signature.mjs';
import {afterKeyEnd} from './log-key-end.mjs';
import {restoreSyntheticLogProofArtifact, verifySyntheticRecordLogProof, verifySyntheticTiledLogProof} from './log-proof.mjs';
import {isValidationTime} from './token-chain.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const load = name => JSON.parse(read(name));
export const vector = load('log-time-coverage.json');
export const ruleOrder = load('caller-rule-order.json');
const recordForm = load('covered-record-form.json');
const operation = read('operation-evidence.json');
const jws = load('optional-jws.json');
const external = load('log-test-policy.json');
const base64 = value => Buffer.from(value, 'base64');
const sha256 = value => createHash('sha256').update(value).digest('hex');

const noPolicy = {requireAttestation: false, requireUserPresence: false,
  requireUserVerification: false, requireAssociatedWebAuthnResult: false};
const [listedOperation] =
  inspectSyntheticOperation(JSON.parse(operation), noPolicy).classicalSignatures;
assert(verify(null, Buffer.from(jws.signingInputAscii, 'ascii'),
  createPublicKey({key: Buffer.from(jws.publicKeySpkiDerHex, 'hex'), format: 'der', type: 'spki'}),
  Buffer.from(jws.signatureHex, 'hex')));
const {keyGeneration, signingOperation} = JSON.parse(operation);
// The two classical signatures that the caller has verified, with their key and signed content.
export const signatures = {
  operation: {signatureHash: listedOperation.signatureHash,
    keyHex: keyGeneration.cosePublicKeyHex, contentHex: signingOperation.tbsHex},
  jws: {signatureHash: sha256(Buffer.from(jws.signatureHex, 'hex')),
    keyHex: jws.publicKeySpkiDerHex,
    contentHex: Buffer.from(jws.signingInputAscii, 'ascii').toString('hex')},
};

export function coveredBytes(name) {
  if (name === 'operation') return operation;
  if (name === 'jws') return Buffer.from(jws.compactAscii, 'ascii');
  return base64((vector.covered[name] ?? ruleOrder.covered[name]).bytesBase64);
}

// The proof of a case with the log policy that verifies it.
// previousCheckpoint names another one in log-proof.json for the Ed25519 log.
export function input(name, verificationTime = vector.verificationTime, previousCheckpoint) {
  if (name === 'log-proof.json') return {covered: 'jws',
    proof: restoreSyntheticLogProofArtifact(base64(load(name).proofArtifactBase64)),
    policy: {signatureScheme: 'ed25519-external', origin: external.origin,
      keyName: external.keyName, keyIdHex: external.keyIdHex,
      publicKeyRawHex: external.publicKeyRawHex,
      previousCheckpointNoteBytes: base64(previousCheckpoint ? load(name)[previousCheckpoint] :
        external.previousCheckpointBase64)}};
  const item = vector.proofs[name] ?? ruleOrder.proofs[name];
  return {covered: item.covered,
    proof: {entryIndex: item.entryIndex, checkpointNoteBytes: base64(item.checkpointNoteBase64),
      entryBundleBytes: base64(item.entryBundleBase64),
      levelZeroTileBytes: base64(item.levelZeroTileBase64),
      inclusionPathHex: item.inclusionPathHex, consistencyPathHex: item.consistencyPathHex},
    policy: {signatureScheme: 'ml-dsa-87', origin: vector.origin, keyName: vector.origin,
      ...vector.keys.log, at: Date.parse(verificationTime) / 1000,
      previousCheckpointNoteBytes: base64(item.previousCheckpointBase64)}};
}

// What the covered bytes hold. A compact JWS holds its signing input and its signature, but no key.
export function contents(name, bytes) {
  if (name === 'signatureOnly') return {signature: bytes};
  if (name === 'jws') {
    const {signature, signingInput} = readJws(bytes);
    return {signature, contentHex: signingInput.toString('hex')};
  }
  const {signature, publicKey, content} = readOperationRecord(bytes);
  return {signature, keyHex: publicKey.toString('hex'), contentHex: content.toString('hex')};
}

// The covered bytes must hold the listed signature, its public key and the signed content.
// A record with another form holds nothing.
export function holds(name, {signatureHash, keyHex, contentHex}, bytes = coveredBytes(name)) {
  let found;
  try {
    found = contents(name, bytes);
  } catch {
    return false;
  }
  return sha256(found.signature) === signatureHash && found.keyHex !== undefined && found.keyHex === keyHex &&
    found.contentHex === contentHex;
}

export const verifierOf = covered =>
  covered === 'jws' ? verifySyntheticTiledLogProof : verifySyntheticRecordLogProof;

// Example caller. timeSource is its own configuration for one log key. It has accepted the
// clock of that log, and it alone can know whether the operator is independent. The caller
// reports to checked, if given, the key, note and time that decided.
export function coverage(proofName, timeSource, verificationTime, checked, previousCheckpoint) {
  // Without a time, input takes that of the vector.
  if (verificationTime !== undefined && !isValidationTime(verificationTime)) return 'validation-time-form';
  const {covered, proof, policy} = input(proofName, verificationTime, previousCheckpoint);
  if (timeSource === null || timeSource.publicKeyRawHex !== policy.publicKeyRawHex)
    return 'not-a-time-source';
  if (timeSource.operatorIndependent !== true) return 'operator-not-independent';
  if (policy.signatureScheme !== 'ml-dsa-87') return 'not-ml-dsa-87';
  const {accuracyMicros} = timeSource;  // Read once for both checks and the sum.
  if (accuracyMicros === undefined) return 'accuracy-not-configured';
  if (accuracyMicros < 1000000) return 'accuracy-below-one-second';
  let result;
  try {
    result = verifierOf(covered)(coveredBytes(covered), proof, policy);
  } catch {
    return 'proof-refused';
  }
  if (!holds(covered, signatures[covered] ?? signatures.operation)) return 'content-not-covered';
  // The time of the previous checkpoint belongs only to entries of its own tree.
  const inPrevious = result.index < result.previousSize;
  const time = inPrevious ? result.previousCheckpointTimestamp : result.checkpointTimestamp;
  checked?.({publicKeyRawHex: policy.publicKeyRawHex, time: BigInt(time) * 1000000n,
    note: inPrevious ? policy.previousCheckpointNoteBytes : proof.checkpointNoteBytes});
  const latest = BigInt(time) * 1000000n + BigInt(accuracyMicros);
  return latest < utcMicros(vector.classicalDeadline) ? 'counts' : 'not-before-the-deadline';
}
export const configured = source => source && {...source,
  publicKeyRawHex: (vector.keys[source.key] ?? external).publicKeyRawHex};

// Example caller with a validation time. trustedUntil in timeSource is the configuration of
// the relying party for the end of its trust in the log key. No token makes good a failed
// condition above. A test can give a function that keeps the results of coverage.
export function coverageAt(proofName, timeSource, validationTime, evidence, conditions = coverage) {
  // The conditions use this time too, and coverage checks its form before all of them.
  let decided;
  const result = conditions(proofName, timeSource, validationTime, value => { decided = value; });
  if (result !== 'counts') return [result];
  return afterKeyEnd(decided, timeSource.trustedUntil, validationTime, evidence);
}
