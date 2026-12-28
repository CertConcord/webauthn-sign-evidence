// Builds vectors/timestamp-token-chain-of-three.json: chains of three ML-DSA-87 timestamp tokens in
// which one renewal record or one time is wrong, or tokens fail the rules for revoked certificates. The
// keys exist only in memory, so a rebuild yields new roots and new, equally valid tokens. No certificate
// was revoked, and no RSA or Ed25519 signature is made. An optional argument names another output file.
import {readFileSync, writeFileSync} from 'node:fs';
import {issue, newRoot, newSigner, utcTime} from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const base64 = value => Buffer.from(value).toString('base64');
const validity = [utcTime('261101000000Z'), utcTime('371201000000Z')];
const roots = {root: newRoot({validity}), other: newRoot({validity, serial: '03'})};
const signers = Object.fromEntries(['one', 'two', 'three'].map((name, index) =>
  [name, newSigner({issuer: roots.root, serial: `7${index + 1}`, ownKey: true, validity})]));
signers.late = newSigner({issuer: roots.root, serial: '74', ownKey: true,
  validity: [utcTime('270201000000Z'), validity[1]]});

const records = {}, tokens = {};
let serial = 0xc00;
function token(name, signer, genTime, record) {
  const covered = record === 'operation' ? read('operation-evidence.json') : Buffer.from(records[record], 'base64');
  tokens[name] = {signer, record, ...issue(covered, genTime, (serial++).toString(16).padStart(4, '0'),
    undefined, {signer: signers[signer]})};
}
const renewalRecord = (name, before, root = 'root') => {
  records[name] = base64(JSON.stringify({format: 'synthetic-token-renewal-record-v1',
    tokenDerBase64: tokens[before].tokenDerBase64, rootCertificateDerBase64: base64(roots[root].certificate)}));
};
const [FIRST, SECOND, THIRD] = ['20261201000000Z', '20270115000000Z', '20270215000000Z'];
token('first', 'one', FIRST, 'operation');
token('otherFirst', 'one', FIRST, 'operation');
renewalRecord('ofFirst', 'first');
renewalRecord('ofOtherFirst', 'otherFirst');
token('second', 'two', SECOND, 'ofFirst');
token('otherSecond', 'two', SECOND, 'ofFirst');
token('secondOverOtherFirst', 'two', SECOND, 'ofOtherFirst');
renewalRecord('ofSecond', 'second');
renewalRecord('ofOtherSecond', 'otherSecond');
renewalRecord('ofSecondOverOtherFirst', 'secondOverOtherFirst');
renewalRecord('ofSecondWithOtherRoot', 'second', 'other');
token('third', 'three', THIRD, 'ofSecond');
token('thirdOverOtherSecond', 'three', THIRD, 'ofOtherSecond');
token('thirdAfterOtherFirst', 'three', THIRD, 'ofSecondOverOtherFirst');
token('thirdOverOtherRoot', 'three', THIRD, 'ofSecondWithOtherRoot');
token('thirdOverSecondRecord', 'three', THIRD, 'ofFirst');
token('thirdBeforeSecond', 'three', '20270114000000Z', 'ofSecond');
token('secondBeforeFirst', 'two', '20261130000000Z', 'ofFirst');
renewalRecord('ofSecondBeforeFirst', 'secondBeforeFirst');
token('thirdAfterSecondBeforeFirst', 'three', THIRD, 'ofSecondBeforeFirst');
token('secondOutside', 'late', SECOND, 'ofFirst');
renewalRecord('ofSecondOutside', 'secondOutside');
token('thirdAfterSecondOutside', 'three', THIRD, 'ofSecondOutside');

const NOT_RENEWED = 'not-renewed-before-revocation', AFTER = 'token-after-revocation',
  EARLIER = 'earlier-than-the-renewed-token';
const right = [{token: 'first'}, {token: 'second', record: 'ofFirst'}, {token: 'third', record: 'ofSecond'}];
const fact = (certificate, revokedAt, reason) => ({certificate, revokedAt, reason});
const add = (id, expected, {chain = right, trusted = ['root', 'other'], revocations} = {}) => ({id,
  validationTime: '2027-03-01T00:00:00Z', evidence: {record: 'operation', chain, root: 'root', trusted},
  ...(revocations && {revocations}), expected});
const [first, second] = right;
const otherRoot = [first, second, {token: 'thirdOverOtherRoot', record: 'ofSecondWithOtherRoot'}];
// Reason 1 asks for a renewal before the limit; with reason 4 only a token from before it is valid.
const oneRenew = fact('one', '2027-01-10T00:00:00Z', 1), oneAfter = fact('one', '2026-11-20T00:00:00Z', 4);
const twoRenew = fact('two', '2027-02-10T00:00:00Z', 1), twoAfter = fact('two', '2027-01-10T00:00:00Z', 4);
const threeRenew = fact('three', '2027-02-20T00:00:00Z', 1), threeAfter = fact('three', '2027-02-10T00:00:00Z', 4);
const cases = [
  add('three-tokens', 'counts'),
  add('second-record-holds-another-token', 'token-not-covered', {chain: [first,
    {token: 'secondOverOtherFirst', record: 'ofOtherFirst'}, {token: 'thirdAfterOtherFirst', record: 'ofSecondOverOtherFirst'}]}),
  add('third-record-holds-another-token', 'token-not-covered', {chain: [first, second,
    {token: 'thirdOverOtherSecond', record: 'ofOtherSecond'}]}),
  add('third-record-holds-another-trusted-root', 'token-not-verified', {chain: otherRoot}),
  add('third-record-holds-a-root-that-is-not-trusted', 'root-not-trusted', {chain: otherRoot, trusted: ['root']}),
  add('third-token-over-another-record', 'token-not-verified', {chain: [first, second,
    {token: 'thirdOverSecondRecord', record: 'ofSecond'}]}),
  add('third-earlier-than-second', EARLIER, {chain: [first, second, {token: 'thirdBeforeSecond', record: 'ofSecond'}]}),
  add('second-earlier-than-first', EARLIER, {chain: [first, {token: 'secondBeforeFirst', record: 'ofFirst'},
    {token: 'thirdAfterSecondBeforeFirst', record: 'ofSecondBeforeFirst'}]}),
  add('second-outside-its-certificates', 'outside-its-certificates', {chain: [first, {token: 'secondOutside', record: 'ofFirst'},
    {token: 'thirdAfterSecondOutside', record: 'ofSecondOutside'}]}),
  add('first-renewed-before-revocation', 'counts', {revocations: [fact('one', '2027-02-01T00:00:00Z', 1)]}),
  add('first-not-renewed', NOT_RENEWED, {revocations: [oneRenew]}),
  add('second-after-revocation', AFTER, {revocations: [twoAfter]}),
  add('first-not-renewed-and-second-after-revocation', NOT_RENEWED, {revocations: [oneRenew, twoAfter]}),
  add('first-after-revocation', AFTER, {revocations: [oneAfter]}),
  add('second-not-renewed', NOT_RENEWED, {revocations: [twoRenew]}),
  add('first-after-revocation-and-second-not-renewed', AFTER, {revocations: [oneAfter, twoRenew]}),
  add('third-after-revocation', AFTER, {revocations: [threeAfter]}),
  add('second-not-renewed-and-third-after-revocation', NOT_RENEWED, {revocations: [twoRenew, threeAfter]}),
  add('second-after-revocation-and-third-not-renewed', AFTER, {revocations: [twoAfter, threeRenew]}),
];

const vector = {
  scope: 'Chains of three timestamp tokens over the operation record. In five cases one renewal record or the token over it is wrong, in three a token has a wrong time, and in ten the caller states revoked certificates. A test signer issued the tokens and chose every genTime; no TSA took part and no certificate was revoked. The rules belong to this component.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  operationDeadline: JSON.parse(read('timestamp-token-chain.json')).classicalDeadline,
  certificatesDerBase64: Object.fromEntries(Object.entries(signers).map(([name, {certificate}]) => [name, base64(certificate)])),
  rootsDerBase64: Object.fromEntries(Object.entries(roots).map(([name, {certificate}]) => [name, base64(certificate)])),
  recordsBase64: records,
  tokens,
  cases,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/timestamp-token-chain-of-three.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
