// Shared by the tests of the callers with a validation time. The callers of the RSA token, the
// operation signature and the two checkpoint signatures. That of the JWS signature is in
// jws-signature.mjs.
import assert from 'node:assert/strict';
import {X509Certificate, createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {readCheckpointRecord, readCoveredRecord, readOperationRecord} from './covered-record.mjs';
import {inspectSyntheticOperation} from './evidence.mjs';
import {isBefore, utcMicros, withinValidity} from './fixed-timestamp-token.mjs';
import {renewalContents} from './jws-signature.mjs';
import {restoreSyntheticLogProofArtifact, verifySyntheticTiledLogProof} from './log-proof.mjs';
import {restoreSyntheticOuterEvidence} from './outer-evidence.mjs';
import {readRsaResponse} from './rsa-timestamp-response.mjs';
import {isAfterRevocation, isValidationTime, renewalLimits, revocationsAt, tokenChain, tokenChainWithFacts,
  withRecord} from './token-chain.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const load = name => JSON.parse(read(name));
const base64 = value => Buffer.from(value, 'base64');
const digest = (algorithm, value) => createHash(algorithm).update(value).digest('hex');
const timed = load('classical-evidence-at-a-validation-time.json');
const rsaValidity = load('rsa-timestamp-certificate-validity.json');

export const rsaRoot = new X509Certificate(load('optional-jws-response.json').testRootPem);
export const rsaRootOf = name => name === 'stored' ? rsaRoot :
  new X509Certificate(base64(rsaValidity.rsaRootsDerBase64[name]));
export const snapshot = base64(load('later-timestamp.json').frozenOuterSnapshotBase64);

// The first token of an outer snapshot, read with the request beside it.
export const readFirst = (outer, root = rsaRoot) => readRsaResponse({
  response: Buffer.from(outer.timestampResponseDerBytes()),
  request: Buffer.from(outer.timestampRequestDerBytes()),
  covered: Buffer.from(outer.compactJwsBytes()), root: root.raw});

// Until the deadline and the end of both RSA certificates the token needs no renewal.
export const needsNoRenewal = (time, deadline, certificates) => BigInt(time) * 1000n < utcMicros(deadline) &&
  certificates.every(({validTo}) => time <= Date.parse(validTo));
export const earliest = times => times.reduce((a, b) => utcMicros(b) < utcMicros(a) ? b : a);
// The end of a certificate, which node gives in another form, as a stated time.
export const endOf = ({validTo}) => new Date(validTo).toISOString();

// Example caller with a validation time. The RSA token alone counts while it needs no
// renewal. A caller that gives a chain gets the decision on the whole chain at any time.
// revocations are facts about the RSA certificate and about those of the chain. root is the
// RSA root that the caller has configured. A test can give another reader of the RSA token or
// another outer snapshot that the caller holds.
export function firstTokenAt(validationTime, evidence, deadline = timed.timestampDeadline, revocations,
  root = rsaRoot, read = readFirst, stored = snapshot) {
  if (!isValidationTime(validationTime)) return 'validation-time-form';
  let facts;
  try {
    facts = revocationsAt(validationTime, revocations);
  } catch {
    return 'revocation-form';
  }
  const outer = restoreSyntheticOuterEvidence(stored);
  const first = read(outer, root);
  const time = Date.parse(validationTime);
  const certificates = [first.signer, root];
  if (BigInt(time) * 1000n < first.genTimeMicros) return 'before-the-first-token';
  if (!withinValidity(first)) return 'first-token-outside-its-certificates';
  if (isAfterRevocation(facts, first.signer, first.latest)) return 'token-after-revocation';
  const limits = renewalLimits(facts, first.signer);
  if (evidence === undefined)
    return limits.length === 0 && needsNoRenewal(time, deadline, certificates) ? 'counts' : 'no-renewal';
  const record = evidence.record;  // Read once, so that the record checked here is the one that the chain covers.
  const held = renewalContents(record, stored);
  if (!held.snapshot?.equals(stored)) return 'snapshot-not-covered';
  if (!held.root?.equals(root.raw)) return 'root-not-covered';
  // The facts are those read above; reading them again could give others.
  const chain = tokenChainWithFacts({...withRecord(evidence, record), validationTime,
    deadline: earliest([deadline, ...limits, ...certificates.map(endOf)])}, facts);
  if (chain.result !== 'counts') return chain.result;
  return chain.latest < first.genTimeMicros ? 'earlier-than-the-first-token' : 'counts';
}

export const operation = read('operation-evidence.json');
const operationDeadline = load('operation-record-content.json').operationDeadline;
const noPolicy = {requireAttestation: false, requireUserPresence: false,
  requireUserVerification: false, requireAssociatedWebAuthnResult: false};
export const listed = bytes =>
  inspectSyntheticOperation(readCoveredRecord(bytes), noPolicy).classicalSignatures;

const [listedSignature] = listed(operation);

// Binds the covered bytes to one signature listed in classicalSignatures, to the public key
// under which it was verified and to the signed content. No other member is compared.
export function coveredSignature(bytes, {signatureHash}) {
  const {signature, publicKey, content} = readOperationRecord(bytes);
  const verified = readOperationRecord(operation);
  assert.equal(signature.length, 64);
  assert.equal(digest('sha256', signature), signatureHash, 'covered signature');
  assert(publicKey.equals(verified.publicKey), 'covered public key');
  assert(content.equals(verified.content), 'covered content');
  return signatureHash;
}

export function holdsTheSignature(bytes) {
  try {
    return coveredSignature(bytes, listedSignature) !== undefined;
  } catch {
    return false;
  }
}

// Example caller with a validation time. The signature has no time of its own, so without
// evidence it never counts.
export function operationSignatureAt(validationTime, evidence, revocations) {
  if (!isValidationTime(validationTime)) return 'validation-time-form';
  if (evidence === undefined) return 'no-coverage';
  const record = evidence.record;  // Read once, so that the record checked here is the one that the chain covers.
  if (!holdsTheSignature(record)) return 'content-not-covered';
  return tokenChain({...withRecord(evidence, record), validationTime, revocations, deadline: operationDeadline}).result;
}

const policy = load('log-test-policy.json');
// The result for the two checkpoints. classicalSignatures lists the previous one first, then the current one.
export const checkpointResult = verifySyntheticTiledLogProof(
  Buffer.from(load('optional-jws.json').compactAscii, 'ascii'),
  restoreSyntheticLogProofArtifact(base64(load('log-proof.json').proofArtifactBase64)), {
    origin: policy.origin, keyName: policy.keyName, keyIdHex: policy.keyIdHex,
    publicKeyRawHex: policy.publicKeyRawHex,
    previousCheckpointNoteBytes: base64(policy.previousCheckpointBase64),
  });
export const verified = {
  previous: {signature: checkpointResult.classicalSignatures[0], noteSha256: checkpointResult.previousCheckpointSha256},
  current: {signature: checkpointResult.classicalSignatures[1], noteSha256: checkpointResult.checkpointSha256},
};

// Example caller with a validation time, for one listed signature and the chain of tokens
// that the caller gives for it. The two signatures can have the same chain or one each.
export function countsAt({noteSha256}, evidence, validationTime) {
  if (!isValidationTime(validationTime)) return 'validation-time-form';
  if (evidence === undefined) return 'no-coverage';
  let record, held;
  try {
    record = evidence.record;  // Read once, so that the record checked here is the one that the chain covers.
    held = readCheckpointRecord(record);
  } catch {
    return 'checkpoint-record';
  }
  if (held.publicKeyRawHex !== policy.publicKeyRawHex) return 'log-key-not-covered';
  if (!held.notes.some(note => digest('sha256', note) === noteSha256)) return 'checkpoint-not-covered';
  return tokenChain({...withRecord(evidence, record), deadline: timed.checkpointDeadline, validationTime}).result;
}
