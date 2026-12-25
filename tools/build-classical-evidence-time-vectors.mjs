// Builds vectors/classical-evidence-at-a-validation-time.json: whether the RSA timestamp token
// of the outer snapshot and the two Ed25519 checkpoint signatures count at a validation time.
// The covered records are those of first-token-renewal.json and log-checkpoint-coverage.json,
// and only the ML-DSA-87 timestamp tokens over them are new. The token keys exist only in
// memory, so a rebuild yields new roots and new, equally valid tokens. An optional argument
// names another output file.
import {X509Certificate} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {elements} from '../reference/fixed-timestamp-token.mjs';
import {issue, newRoot, newSigner, utcTime} from './synthetic-timestamp.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url)));
const base64 = value => Buffer.from(value, 'base64');
const renewal = load('first-token-renewal.json');
const coverage = load('log-checkpoint-coverage.json');
const responses = load('optional-jws-response.json');
const iso = text => new Date(text).toISOString().replace('.000', '');

const roots = {}, signers = {};
for (const [name, serial, from, to] of [['first', '20', '261101000000Z', '271201000000Z'],
  ['second', '21', '270601000000Z', '361201000000Z'], ['late', '22', '360101000000Z', '401201000000Z']]) {
  const validity = [utcTime(from), utcTime(to)];
  const issuer = newRoot({validity});
  roots[name] = issuer.certificate;
  signers[name] = newSigner({issuer, serial, ownKey: true, validity});
}

const records = {}, tokens = {};
let serial = 0x400;
function token(name, covered, genTime, by = 'first') {
  const bytes = covered.bytesBase64 ? base64(covered.bytesBase64) : records[covered];
  tokens[name] = issue(bytes, genTime, (serial++).toString(16).padStart(4, '0'), undefined,
    {signer: signers[by]});
}
// A renewal record over an earlier token, and the token of the second signer over it.
function renew(name, renewed, genTime) {
  records[name] = Buffer.from(JSON.stringify({format: 'synthetic-token-renewal-record-v1',
    tokenDerBase64: tokens[renewed].tokenDerBase64,
    rootCertificateDerBase64: roots.first.toString('base64')}), 'utf8');
  token(name, name, genTime, 'second');
}

const JANUARY = '20270110000000Z', NOVEMBER = '20271101000000Z', END = '20271201000000Z';
const {snapshotAndRoot} = renewal.covered;
for (const name of ['snapshotAndRoot', 'snapshotOnly', 'otherRoot', 'otherSnapshot', 'signatureOnly'])
  token(name, renewal.covered[name], JANUARY);
token('beforeTheDeadline', snapshotAndRoot, '20270314235958.999999Z');
token('atTheDeadline', snapshotAndRoot, '20270314235959Z');
token('beforeTheRootEnds', snapshotAndRoot, '20361124013315.999999Z', 'late');
token('whenTheRootEnds', snapshotAndRoot, '20361124013316Z', 'late');
token('withTheFirstToken', snapshotAndRoot, '20261127013339Z');
token('beforeTheFirstToken', snapshotAndRoot, '20261127013338.999999Z');
renew('renewed', 'snapshotAndRoot', NOVEMBER);
renew('renewedTooLate', 'snapshotAndRoot', END);
const [reply] = elements(base64(load('later-timestamp.json').laterResponseDerBase64));
tokens.rsaSecondToken = {tokenDerBase64: elements(reply.content)[1].raw.toString('base64')};

const DECEMBER = '20261201000000Z';
const checkpointRecords = ['bothCheckpoints', 'previousCheckpoint', 'currentCheckpoint', 'proofArtifact',
  'otherKey', 'sameSignatureOtherText'];
for (const name of checkpointRecords) token(name, coverage.covered[name], DECEMBER);
token('checkpointSignature', coverage.covered.signatureOnly, DECEMBER);
token('bothBeforeTheDeadline', coverage.covered.bothCheckpoints, '20261201235958.999999Z');
token('bothAtTheDeadline', coverage.covered.bothCheckpoints, '20261201235959Z');
renew('bothRenewed', 'bothCheckpoints', NOVEMBER);
renew('bothRenewedTooLate', 'bothCheckpoints', END);
renew('previousRenewed', 'previousCheckpoint', NOVEMBER);
renew('currentRenewed', 'currentCheckpoint', NOVEMBER);

const trusted = Object.keys(roots);
const one = (record, name = record, root = 'first') => ({record, chain: [{token: name}], root, trusted});
const two = (record, name = record, later = 'renewed') => ({record,
  chain: [{token: name}, {token: later, record: later}], root: 'second', trusted});
const LATE = '2040-01-01T00:00:00Z';
const after = '2027-09-01T00:00:00Z', later = '2028-06-01T00:00:00Z';
const february = '2027-02-01T00:00:00Z';
const item = (id, expected, validationTime, evidence, deadline) => ({id, validationTime,
  ...(deadline && {deadline}), ...(evidence && {evidence}), expected});
const over = (name, root) => one('snapshotAndRoot', name, root);
const checkpoint = (id, previous, current, validationTime, evidence) =>
  ({id, validationTime, ...evidence, expected: {previous, current}});
const both = (id, expected, validationTime, evidence) => checkpoint(id, expected, expected,
  validationTime, evidence && {previous: evidence, current: evidence});
const leaf = new X509Certificate(responses.testLeafPem);

const vector = {
  scope: 'Decisions on classical signatures at a validation time: the RSA timestamp token of the outer snapshot, and the two Ed25519 checkpoint signatures of the external log proof. The covered records are those of first-token-renewal.json and log-checkpoint-coverage.json. A test signer issued the ML-DSA-87 timestamp tokens and chose every genTime; no TSA took part. The validation time is an input of the caller. The rules belong to this component. No RSA or Ed25519 signature was made for this vector.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  timestampDeadline: renewal.timestampDeadline,
  checkpointDeadline: coverage.classicalDeadline,
  firstTokenPeriod: {genTime: '2026-11-27T01:33:40Z', signerNotAfter: iso(leaf.validTo),
    rootNotAfter: iso(new X509Certificate(responses.testRootPem).validTo)},
  rules: {
    'before-the-first-token': 'The validation time is not before the genTime of the RSA token.',
    'no-renewal': 'Without a chain, the validation time is before the deadline and not after the end of either RSA certificate.',
    'snapshot-not-covered': 'The first token of the chain covers a renewal record with the exact outer snapshot.',
    'root-not-covered': 'That record holds the RSA root certificate.',
    'earlier-than-the-first-token': 'The latest time of the first renewal is not before the genTime of the RSA token.',
    'no-coverage': 'There is a chain for the checkpoint signature.',
    'checkpoint-record': 'The first token of that chain covers a checkpoint record that can be read.',
    'log-key-not-covered': 'The record holds the public key of the log.',
    'checkpoint-not-covered': 'The record holds the exact note of the checkpoint.',
  },
  rootsDerBase64: Object.fromEntries(Object.entries(roots).map(([name, value]) => [name, value.toString('base64')])),
  recordsBase64: Object.fromEntries(Object.entries(records).map(([name, value]) => [name, value.toString('base64')])),
  tokens,
  firstToken: [
    item('token-alone-at-its-time', 'counts', '2026-11-27T01:33:40Z'),
    item('token-alone-one-second-before-its-time', 'before-the-first-token', '2026-11-27T01:33:39Z'),
    item('token-alone-one-second-before-the-deadline', 'counts', '2027-03-14T23:59:59Z'),
    item('token-alone-at-the-deadline', 'no-renewal', '2027-03-15T00:00:00Z'),
    item('token-alone-at-the-end-of-the-root', 'counts', '2036-11-24T01:33:17Z', undefined, LATE),
    item('token-alone-one-second-after-the-end-of-the-root', 'no-renewal', '2036-11-24T01:33:18Z', undefined, LATE),
    item('token-alone-in-february', 'counts', february),
    item('broken-renewal-at-the-same-time', 'root-not-covered', february, one('snapshotOnly')),
    item('renewed-at-the-same-time', 'counts', february, over('snapshotAndRoot')),
    item('renewed', 'counts', after, over('snapshotAndRoot')),
    item('renewal-one-microsecond-before-the-deadline', 'counts', after, over('beforeTheDeadline')),
    item('renewal-at-the-deadline', 'after-the-deadline', after, over('atTheDeadline')),
    item('renewal-one-microsecond-before-the-end-of-the-root', 'counts', '2037-01-01T00:00:00Z', over('beforeTheRootEnds', 'late'), LATE),
    item('renewal-at-the-end-of-the-root', 'after-the-deadline', '2037-01-01T00:00:00Z', over('whenTheRootEnds', 'late'), LATE),
    item('renewal-at-the-time-of-the-first-token', 'counts', after, over('withTheFirstToken')),
    item('renewal-one-microsecond-before-the-first-token', 'earlier-than-the-first-token', after, over('beforeTheFirstToken')),
    item('another-root', 'root-not-covered', after, one('otherRoot')),
    item('another-first-transaction', 'snapshot-not-covered', after, one('otherSnapshot')),
    item('signature-value-only', 'snapshot-not-covered', after, one('signatureOnly')),
    item('rsa-second-token', 'token-not-verified', after, over('rsaSecondToken')),
    item('renewal-at-the-end-of-its-certificates', 'counts', '2027-12-01T00:00:00Z', over('snapshotAndRoot')),
    item('renewal-one-second-after-the-end-of-its-certificates', 'certificates-ended', '2027-12-01T00:00:01Z', over('snapshotAndRoot')),
    item('renewed-again', 'counts', later, two('snapshotAndRoot')),
    item('renewed-again-too-late', 'renewed-too-late', later, two('snapshotAndRoot', undefined, 'renewedTooLate')),
    item('renewal-root-not-trusted', 'root-not-trusted', after, {...over('snapshotAndRoot'), trusted: ['second', 'late']}),
    item('validation-before-the-renewal', 'before-the-last-token', '2027-01-09T23:59:59Z', over('snapshotAndRoot')),
  ],
  checkpoints: [
    both('one-chain-for-both', 'counts', after, one('bothCheckpoints')),
    checkpoint('one-chain-for-each', 'counts', 'counts', after,
      {previous: one('previousCheckpoint'), current: one('currentCheckpoint')}),
    both('one-renewed-chain-for-both', 'counts', later, two('bothCheckpoints', undefined, 'bothRenewed')),
    checkpoint('previous-chain-ended', 'certificates-ended', 'counts', later,
      {previous: one('previousCheckpoint'), current: two('currentCheckpoint', undefined, 'currentRenewed')}),
    checkpoint('current-chain-ended', 'counts', 'certificates-ended', later,
      {previous: two('previousCheckpoint', undefined, 'previousRenewed'), current: one('currentCheckpoint')}),
    checkpoint('only-the-previous-covered', 'counts', 'no-coverage', after, {previous: one('previousCheckpoint')}),
    checkpoint('only-the-current-covered', 'no-coverage', 'counts', after, {current: one('currentCheckpoint')}),
    checkpoint('previous-checkpoint-for-both', 'counts', 'checkpoint-not-covered', after,
      {previous: one('previousCheckpoint'), current: one('previousCheckpoint')}),
    checkpoint('current-checkpoint-for-both', 'checkpoint-not-covered', 'counts', after,
      {previous: one('currentCheckpoint'), current: one('currentCheckpoint')}),
    both('another-log-key', 'log-key-not-covered', after, one('otherKey')),
    both('signature-bytes-only', 'checkpoint-record', after, one('signatureOnly', 'checkpointSignature')),
    both('proof-artifact', 'checkpoint-record', after, one('proofArtifact')),
    both('same-signature-under-other-text', 'checkpoint-not-covered', after, one('sameSignatureOtherText')),
    both('one-microsecond-before-the-deadline', 'counts', after, one('bothCheckpoints', 'bothBeforeTheDeadline')),
    both('at-the-deadline', 'after-the-deadline', after, one('bothCheckpoints', 'bothAtTheDeadline')),
    both('at-the-end-of-the-certificates', 'counts', '2027-12-01T00:00:00Z', one('bothCheckpoints')),
    both('one-second-after-the-end-of-the-certificates', 'certificates-ended', '2027-12-01T00:00:01Z', one('bothCheckpoints')),
    both('root-not-trusted', 'root-not-trusted', after, {...one('bothCheckpoints'), trusted: ['second', 'late']}),
    both('renewed-too-late', 'renewed-too-late', later, two('bothCheckpoints', undefined, 'bothRenewedTooLate')),
    both('before-the-deadline-without-coverage', 'no-coverage', '2026-12-01T12:00:00Z'),
  ],
};
writeFileSync(process.argv[2] ?? new URL('../vectors/classical-evidence-at-a-validation-time.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n');
