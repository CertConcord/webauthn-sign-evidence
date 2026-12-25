import assert from 'node:assert/strict';
import {X509Certificate, createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {inspectSyntheticOperation} from './evidence.mjs';
import {checkFixedToken, isBefore, latestTime, withinValidity} from './fixed-timestamp-token.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const load = name => JSON.parse(read(name));
const vector = load('timestamp-accuracy.json');
const renewal = load('first-token-renewal.json');
const validity = load('timestamp-certificate-validity.json');
const base64 = value => Buffer.from(value, 'base64');
const digest = (algorithm, value) => createHash(algorithm).update(value).digest('hex');
const anchor = base64(vector.trustAnchorDerBase64);
const covered = {
  operation: read('operation-evidence.json'),
  renewalRecord: base64(renewal.covered.snapshotAndRoot.bytesBase64),
};
const times = (token, root = anchor) =>
  checkFixedToken(base64(token.tokenDerBase64), covered[token.covered], root);
const byId = id => vector.cases.find(item => item.id === id);

// Example caller: the policy accuracy comes from its own configuration for this TSA.
// A token from outside the validity period of its certificates gives no time.
function result({token, policyAccuracyMicros}, deadline = vector.covered[token.covered].deadline,
  root = anchor) {
  const time = times(token, root);
  if (!withinValidity(time, policyAccuracyMicros)) return 'not-before';
  return isBefore(latestTime(time, policyAccuracyMicros), deadline) ? 'before' : 'not-before';
}

test('the vector pins the covered bytes, the tokens and the deadlines of the other vectors', () => {
  for (const [name, item] of Object.entries(vector.covered))
    assert.equal(digest('sha512', covered[name]), item.sha512, name);
  assert.equal(vector.covered.operation.deadline, load('timestamp-coverage.json').classicalDeadline);
  assert.equal(vector.covered.renewalRecord.deadline, renewal.timestampDeadline);
  for (const {id, token} of [...vector.cases, ...vector.refused])
    assert.equal(digest('sha256', base64(token.tokenDerBase64)), token.tokenDerSha256, id);
});

test('each case gives the recorded result', async context => {
  for (const item of vector.cases)
    await context.test(item.id, () => {
      assert.equal(times(item.token).genTime, item.token.genTime);
      assert.equal(result(item), item.result);
    });
});

test('the latest time is exact to one microsecond', () => {
  const latest = id => latestTime(times(byId(id).token), byId(id).policyAccuracyMicros);
  const deadline = BigInt(Date.parse(vector.covered.operation.deadline)) * 1000n;
  assert.equal(latest('milliseconds-only'), deadline - 1000n);
  assert.equal(latest('all-three-fields'), deadline - 1n);
  assert.equal(latest('two-byte-seconds'), deadline - 1000000n);
  for (const id of ['milliseconds-reach-the-deadline', 'one-microsecond-reaches-the-deadline',
    'part-below-one-microsecond', 'policy-accuracy-reaches-the-deadline',
    'policy-does-not-reduce-the-token-accuracy'])
    assert.equal(latest(id), deadline, id);
});

test('a token without accuracy has no latest time, however late the deadline is', () => {
  for (const id of ['absent', 'renewal-without-accuracy']) {
    assert.equal(latestTime(times(byId(id).token)), null, id);
    assert.equal(result(byId(id), '9999-12-31T23:59:59Z'), 'not-before', id);
  }
  // An empty accuracy field is present, so each absent part of it is zero.
  assert.equal(times(byId('empty-accuracy').token).accuracyMicros, 0n);
});

test('a token dated before its certificate gives no time', () => {
  const item = validity.cases.find(({id}) => id === 'certificate-from-the-deadline');
  const root = base64(validity.certificates[item.certificates].rootDerBase64);
  assert.equal(result(item, vector.covered.operation.deadline, root), 'not-before');
});

test('without an accuracy in its token, the covered classical signature does not count', () => {
  const policy = {requireAttestation: false, requireUserPresence: false,
    requireUserVerification: false, requireAssociatedWebAuthnResult: false};
  const [listed] = inspectSyntheticOperation(JSON.parse(covered.operation), policy).classicalSignatures;
  const signature = Buffer.from(JSON.parse(covered.operation).signingOperation.signatureHex, 'hex');
  assert.equal(digest('sha256', signature), listed.signatureHash);
  assert.equal(result(byId('absent')), 'not-before');
  assert.equal(result(byId('empty-accuracy')), 'before');
});

test('without an accuracy in its token, the renewal does not cover the first token', () => {
  const [stated, absent] = ['renewal-with-accuracy', 'renewal-without-accuracy'].map(byId);
  assert.equal(stated.token.genTime, absent.token.genTime);
  assert.equal(stated.token.covered, absent.token.covered);
  const {validTo} = new X509Certificate(load('optional-jws-response.json').testLeafPem);
  for (const deadline of [renewal.timestampDeadline, validTo])
    assert.deepEqual([result(stated, deadline), result(absent, deadline)], ['before', 'not-before']);
});

test('a validly signed token with a wrong time or accuracy form is refused', async context => {
  for (const {id, error, token} of vector.refused)
    await context.test(id, () => assert.throws(() => times(token), {message: error}));
});
