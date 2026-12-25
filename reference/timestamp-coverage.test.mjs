import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {readCoveredRecord, readOperationRecord} from './covered-record.mjs';
import {inspectSyntheticOperation} from './evidence.mjs';
import {checkFixedToken, isBefore, latestTime, withinValidity} from './fixed-timestamp-token.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const vector = JSON.parse(read('timestamp-coverage.json'));
const validity = JSON.parse(read('timestamp-certificate-validity.json'));
const recordForm = JSON.parse(read('covered-record-form.json'));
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
const listed = bytes =>
  inspectSyntheticOperation(readCoveredRecord(bytes), noPolicy).classicalSignatures;

// Binds the covered bytes to one signature listed in classicalSignatures.
function coveredSignature(bytes, {signatureHash}) {
  const {signature} = readOperationRecord(bytes);
  assert.equal(signature.length, 64);
  assert.equal(digest('sha256', signature), signatureHash, 'covered signature');
  return signatureHash;
}

// Example caller: verify the assertion, bind the token to it, compare the latest
// possible token time with the tier A deadline, and require the token to be from the
// validity period of its certificates. A record with another form covers nothing.
function counts(token, deadline = vector.classicalDeadline, root = anchor, bytes = snapshot) {
  const [signature] = listed(snapshot);
  if (signature === undefined || token === null) return false;
  const time = checkFixedToken(token, bytes, root);
  try {
    coveredSignature(bytes, signature);
  } catch {
    return false;
  }
  return isBefore(latestTime(time), deadline) && withinValidity(time);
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

test('token dated before its certificate does not count', () => {
  const {token, certificates} = validity.cases.find(({id}) => id === 'certificate-from-the-deadline');
  const root = base64(validity.certificates[certificates].rootDerBase64);
  assert.equal(token.genTime, vector.tokens.beforeDeadline.genTime);
  assert.equal(counts(base64(token.tokenDerBase64), vector.classicalDeadline, root), false);
});

test('only a record that all JSON parsers read alike covers the signature', async context => {
  for (const {id, expected, recordBase64, token} of recordForm.operation)
    await context.test(id, () => assert.equal(counts(base64(token.tokenDerBase64),
      vector.classicalDeadline, base64(recordForm.trustAnchorDerBase64), base64(recordBase64)),
    expected === 'covers'));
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
