import assert from 'node:assert/strict';
import {X509Certificate, createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {inspectSyntheticOperation} from './evidence.mjs';
import {checkFixedToken, isBefore, latestTime, utcMicros, withinValidity} from './fixed-timestamp-token.mjs';
import {afterKeyEnd} from './log-key-end.mjs';
import {tokenChain} from './token-chain.mjs';
import {earliest, endOf, firstTokenAt} from './timed-callers.mjs';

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
  const certificate = new X509Certificate(load('optional-jws-response.json').testLeafPem);
  for (const deadline of [renewal.timestampDeadline, endOf(certificate)])
    assert.deepEqual([result(stated, deadline), result(absent, deadline)], ['before', 'not-before']);
});

test('a validly signed token with a wrong time or accuracy form is refused', async context => {
  for (const {id, error, token} of vector.refused)
    await context.test(id, () => assert.throws(() => times(token), {message: error}));
});

test('a stated time keeps its microseconds', () => {
  const second = utcMicros('2026-12-02T00:00:00Z');
  assert.equal(utcMicros('2026-12-02T00:00:00.000001Z'), second + 1n);
  assert.equal(utcMicros('2026-12-02T00:00:00.5Z'), second + 500000n);
  assert.equal(isBefore(second, '2026-12-02T00:00:00.000001Z'), true);
  assert.equal(isBefore(second, '2026-12-02T00:00:00.000000Z'), false);
  assert.equal(earliest(['2026-12-02T00:00:00.000002Z', '2026-12-02T00:00:00.000001Z']),
    '2026-12-02T00:00:00.000001Z');
  // Without a chain the RSA token counts only while the validation time is before the deadline.
  const at = '2026-12-01T00:00:00Z';
  assert.equal(firstTokenAt(at, undefined, '2026-12-01T00:00:00.000001Z'), 'counts');
  assert.equal(firstTokenAt(at, undefined, at), 'no-renewal');
});

test('a stated time of any other form is an error and not another time', () => {
  for (const text of ['2026-12-02', '2026-12-02T01:00:00+01:00', '2026-12-02T00:00:00', '2026-02-30T00:00:00Z',
    '2026-12-01T24:00:00Z', '2026-12-02T00:00:00.Z', '2026-12-02T00:00:00.0000001Z', ' 2026-12-02T00:00:00Z',
    '+002026-12-02T00:00:00Z', 0, null, ['2026-12-02T00:00:00Z']]) {
    assert.throws(() => utcMicros(text), TypeError, String(text));
    assert.throws(() => isBefore(0n, text), TypeError, String(text));
  }
  assert.throws(() => afterKeyEnd({}, '2027-06-01', '2027-09-01T00:00:00Z'), TypeError);
});

test('a configured accuracy is a nonnegative integer, and a chain takes none', () => {
  const bare = {genTimeMicros: 0n, accuracyMicros: null};
  assert.equal(latestTime(bare, 0), 0n);
  for (const accuracy of [-1, 0.5, '1', 1n, NaN]) {
    assert.throws(() => latestTime(bare, accuracy), TypeError, String(accuracy));
    // Also beside a stated accuracy, which alone decides the time.
    assert.throws(() => latestTime({...bare, accuracyMicros: 1}, accuracy), TypeError, String(accuracy));
  }
  const chain = id => {
    const {token} = byId(id);
    return tokenChain({record: covered[token.covered], chain: [{token: base64(token.tokenDerBase64)}],
      lastRoot: anchor, trusted: [anchor], validationTime: '2027-01-01T00:00:00Z', deadline: '2027-01-01T00:00:00Z'}).result;
  };
  assert.deepEqual([chain('renewal-with-accuracy'), chain('renewal-without-accuracy')], ['counts', 'outside-its-certificates']);
});
