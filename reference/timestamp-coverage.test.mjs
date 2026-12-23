import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {inspectSyntheticOperation} from './evidence.mjs';
import {checkFixedToken, isBefore, latestTime} from './fixed-timestamp-token.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const vector = JSON.parse(read('timestamp-coverage.json'));
const snapshot = read('operation-evidence.json');
const otherSnapshot = Buffer.from(snapshot.toString('utf8').replace(
  JSON.parse(snapshot).signingOperation.signatureHex,
  JSON.parse(read('optional-jws.json')).signatureHex), 'utf8');
const digest = (algorithm, value) => createHash(algorithm).update(value).digest('hex');
const base64 = value => Buffer.from(value, 'base64');
const anchor = base64(vector.trustAnchorDerBase64);
const tokenBytes = name => base64(vector.tokens[name].tokenDerBase64);

const noPolicy = {requireAttestation: false, requireUserPresence: false,
  requireUserVerification: false, requireAssociatedWebAuthnResult: false};
const listed = bytes => inspectSyntheticOperation(JSON.parse(bytes), noPolicy).classicalSignatures;

// Binds the covered bytes to one signature listed in classicalSignatures.
function coveredSignature(bytes, {signatureHash}) {
  const signature = Buffer.from(JSON.parse(bytes).signingOperation.signatureHex, 'hex');
  assert.equal(signature.length, 64);
  assert.equal(digest('sha256', signature), signatureHash, 'covered signature');
  return signatureHash;
}

// Example caller: verify the assertion, bind the token to it, then compare the
// latest possible token time with the tier A deadline.
function counts(token, deadline = vector.classicalDeadline) {
  const [signature] = listed(snapshot);
  if (signature === undefined || token === null) return false;
  const latest = latestTime(checkFixedToken(token, snapshot, anchor));
  coveredSignature(snapshot, signature);
  return isBefore(latest, deadline);
}

test('coverage vector pins the operation record and states synthetic times', () => {
  assert.equal(snapshot.length, vector.snapshot.bytes);
  assert.equal(digest('sha512', snapshot), vector.snapshot.sha512);
  assert.equal(otherSnapshot.length, vector.otherSnapshot.bytes);
  assert.equal(digest('sha512', otherSnapshot), vector.otherSnapshot.sha512);
  assert.equal(vector.genTimeIsSynthetic, true);
  for (const [name, item] of Object.entries(vector.tokens))
    assert.equal(digest('sha256', tokenBytes(name)), item.tokenDerSha256);
  const time = checkFixedToken(tokenBytes('beforeDeadline'), snapshot, anchor);
  assert.equal(time.genTime, vector.tokens.beforeDeadline.genTime);
  assert(!isBefore(latestTime(time), vector.snapshot.firstCommittedAt));
});

test('ML-DSA-87 token before the deadline keeps the listed Ed25519 signature countable', () => {
  const [signature] = listed(snapshot);
  assert.deepEqual(signature, {algorithm: 'ed25519', role: 'sign-extension-operation',
    signatureHash: vector.snapshot.signatureHash});
  assert.equal(coveredSignature(snapshot, signature), vector.snapshot.signatureHash);
  assert.equal(counts(tokenBytes('beforeDeadline')), true);
});

test('signature without a token does not count', () => {
  assert.equal(counts(null), false);
});

test('token whose upper bound equals the deadline does not count', () => {
  assert.equal(counts(tokenBytes('atDeadline')), false);
  assert.equal(counts(tokenBytes('atDeadline'), '2026-12-02T00:00:01Z'), true);
});

test('token whose upper bound is one second late does not count', () => {
  assert.equal(counts(tokenBytes('afterDeadline')), false);
  assert.equal(counts(tokenBytes('afterDeadline'), '2026-12-02T00:00:02Z'), true);
});

test('late token with a backdated genTime breaks the message digest', () => {
  const token = tokenBytes('afterDeadline');
  token.write('20261201000000Z', token.indexOf('20261202000000Z', 0, 'ascii'), 'ascii');
  assert.throws(() => counts(token), /message digest/);
});

test('valid token over a record with another signature does not cover the listed one', () => {
  const token = tokenBytes('otherSignature');
  checkFixedToken(token, otherSnapshot, anchor);
  assert.throws(() => coveredSignature(otherSnapshot, listed(snapshot)[0]), /covered signature/);
  assert.throws(() => counts(token), /message imprint/);
});

test('changed covered byte breaks the message imprint', () => {
  const changed = Buffer.from(snapshot);
  changed[changed.length - 1] ^= 1;
  assert.throws(() => checkFixedToken(tokenBytes('beforeDeadline'), changed, anchor),
    /message imprint/);
});

test('changed CMS signature octet is rejected', () => {
  const token = tokenBytes('beforeDeadline');
  token[token.length - 1] ^= 1;
  assert.throws(() => checkFixedToken(token, snapshot, anchor), /CMS signature/);
});

test('unrelated test root with the same name is rejected', () => {
  assert.throws(() => checkFixedToken(tokenBytes('beforeDeadline'), snapshot,
    base64(vector.unrelatedAnchorDerBase64)), /certificate chain/);
});
