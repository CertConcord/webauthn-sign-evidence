import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {checkFixedToken, isBefore, latestTime, withinValidity} from './fixed-timestamp-token.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const load = name => JSON.parse(read(name));
const vector = load('timestamp-certificate-validity.json');
const base64 = value => Buffer.from(value, 'base64');
const digest = (algorithm, value) => createHash(algorithm).update(value).digest('hex');
const renewal = load('first-token-renewal.json').covered;
const covered = {
  operation: read('operation-evidence.json'),
  snapshotAndRoot: base64(renewal.snapshotAndRoot.bytesBase64),
  snapshotRootAndJwsKey: base64(renewal.snapshotRootAndJwsKey.bytesBase64),
  bothCheckpoints: base64(load('log-checkpoint-coverage.json').covered.bothCheckpoints.bytesBase64),
};
const check = ({token, certificates}) => checkFixedToken(base64(token.tokenDerBase64),
  covered[token.covered], base64(vector.certificates[certificates].rootDerBase64));

// Example caller: the deadline first, then the validity periods of the two certificates.
function result(item) {
  const time = check(item);
  if (!isBefore(latestTime(time, item.policyAccuracyMicros), item.deadline))
    return 'not-before-the-deadline';
  return withinValidity(time, item.policyAccuracyMicros) ? 'counts' : 'outside-the-validity-period';
}

// UTCTime YYMMDDHHMMSSZ or GeneralizedTime YYYYMMDDHHMMSSZ, in microseconds.
function micros(text) {
  const [, year, ...rest] = /^(\d\d|\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(text);
  const [month, ...others] = rest.map(Number);
  return BigInt(Date.UTC(year.length === 2 ? 2000 + Number(year) : Number(year),
    month - 1, ...others)) * 1000n;
}

test('the vector pins the covered bytes and the tokens', () => {
  for (const [name, item] of Object.entries(vector.covered))
    assert.equal(digest('sha512', covered[name]), item.sha512, name);
  for (const {id, token} of [...vector.cases, ...vector.otherTokens])
    assert.equal(digest('sha256', base64(token.tokenDerBase64)), token.tokenDerSha256, id);
});

test('the reader reads every token and returns both validity periods', async context => {
  for (const item of [...vector.cases, ...vector.otherTokens])
    await context.test(item.id, () => {
      const {genTime, validity} = check(item);
      const {signerValidity, rootValidity} = vector.certificates[item.certificates];
      assert.equal(genTime, item.token.genTime);
      assert.deepEqual(validity, [signerValidity, rootValidity].map(([from, to]) =>
        ({notBefore: micros(from), notAfter: micros(to)})));
    });
});

test('a token counts only within the validity period of both certificates', async context => {
  for (const item of vector.cases)
    await context.test(item.id, () => assert.equal(result(item), item.expected));
});

test('the tokens for the other example callers are inside or outside as stated', () => {
  for (const item of vector.otherTokens)
    assert.equal(withinValidity(check(item)), item.withinValidity, item.id);
});

test('without a latest time, a token is not within the validity period', () => {
  const item = vector.cases.find(({id}) => id === 'policy-accuracy-reaches-not-after');
  assert.equal(withinValidity(check(item)), false);
});
