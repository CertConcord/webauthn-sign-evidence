// Builds vectors/timestamp-certificate-revoked.json: whether timestamp tokens count when the
// caller knows that a TSA certificate was revoked. The covered records are those of merged
// vectors, and only the ML-DSA-87 tokens are new. Their keys exist only in memory, so a
// rebuild yields new certificates and new, equally valid tokens. An optional argument names
// another output file.
import {X509Certificate} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {issue, newRoot, newSigner, utcTime} from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const load = name => JSON.parse(read(name));
const base64 = value => Buffer.from(value, 'base64');
const responses = load('optional-jws-response.json');
const {snapshotAndRoot} = load('first-token-renewal.json').covered;
const {previousCheckpoint, currentCheckpoint} = load('log-checkpoint-coverage.json').covered;

const validity = [utcTime('261101000000Z'), utcTime('361201000000Z')];
const issuer = newRoot({validity});
// The first two certificates have the same key, and each of the others has its own.
const signers = {};
for (const [name, serial, ownKey] of [['first', '31', false], ['firstKeyAgain', '32', false],
  ['second', '33', true], ['third', '34', true], ['unused', '35', true]])
  signers[name] = newSigner({issuer, serial, ownKey, validity});
const certificates = Object.fromEntries(Object.entries(signers).map(([name, value]) => [name, value.certificate]));
certificates.rsa = new X509Certificate(responses.testLeafPem).raw;
certificates.rsaKeyAgain = new X509Certificate(responses.sameKeyAlternateTestLeafPem).raw;
certificates.trailingByte = Buffer.concat([certificates.first, Buffer.from([0])]);
certificates.notACertificate = Buffer.from('not a certificate', 'ascii');

const records = {}, tokens = {};
let serial = 0x500;
function token(name, covered, genTime, by) {
  tokens[name] = issue(covered, genTime, (serial++).toString(16).padStart(4, '0'), undefined,
    {signer: signers[by]});
}
// A token over the renewal record of an earlier token. Both have the name of the new token.
function renew(name, earlier, genTime, by) {
  records[name] = Buffer.from(JSON.stringify({format: 'synthetic-token-renewal-record-v1',
    tokenDerBase64: tokens[earlier].tokenDerBase64,
    rootCertificateDerBase64: issuer.certificate.toString('base64')}), 'utf8');
  token(name, records[name], genTime, by);
}
const operation = read('operation-evidence.json');
token('operation', operation, '20261201000000Z', 'first');
token('operationEarlier', operation, '20261130235959.999999Z', 'first');
renew('renewed', 'operation', '20270601000000Z', 'second');
renew('renewedEarlier', 'operation', '20270531235959.999999Z', 'second');
renew('sameCertificate', 'operation', '20270601000000Z', 'first');
renew('sameKey', 'operation', '20270601000000Z', 'firstKeyAgain');
renew('renewedTwice', 'renewed', '20280601000000Z', 'third');
renew('sameKeyThenThird', 'sameKey', '20280601000000Z', 'third');
const rsaRecord = base64(snapshotAndRoot.bytesBase64);
token('rsaRenewed', rsaRecord, '20270110000000Z', 'second');
token('rsaRenewedEarlier', rsaRecord, '20270109235959.999999Z', 'second');
token('rsaRenewedLate', rsaRecord, '20270401000000Z', 'second');
token('previousCheckpoint', base64(previousCheckpoint.bytesBase64), '20261201000000Z', 'first');
token('currentCheckpoint', base64(currentCheckpoint.bytesBase64), '20261201000000Z', 'second');

// Reason codes of RFC 5280 section 5.3.1.
const KEY = 1, CA = 2, AFFILIATION = 3, SUPERSEDED = 4, CESSATION = 5, HOLD = 6, PRIVILEGE = 9, AA = 10;
const revoked = (certificate, revokedAt, reason, invalidityDate) => ({certificate, revokedAt,
  ...(reason !== undefined && {reason}), ...(invalidityDate !== undefined && {invalidityDate})});
const evidence = (record, ...names) => ({record, root: 'root', trusted: ['root'],
  chain: names.map((name, index) => index ? {token: name, record: name} : {token: name})});
const ONE = evidence('operation', 'operation'), EARLIER = evidence('operation', 'operationEarlier');
const TWO = evidence('operation', 'operation', 'renewed');
const THREE = evidence('operation', 'operation', 'renewed', 'renewedTwice');
const AT = '2027-09-01T00:00:00Z', AFTER = '2028-09-01T00:00:00Z';
const JANUARY = '2027-01-01T00:00:00Z', MARCH = '2027-03-01T00:00:00Z', JULY = '2027-07-01T00:00:00Z';
const LATEST = '2026-12-01T00:00:01Z', RENEWAL = '2027-06-01T00:00:01Z';
const item = (id, expected, validationTime, given, revocations) => ({id, validationTime,
  ...(given && {evidence: given}), ...(revocations !== undefined && {revocations}), expected});
const NOT_RENEWED = 'not-renewed-before-revocation', TOO_LATE = 'token-after-revocation';
const form = (id, revocations) => item('form-' + id, 'revocation-form', AT, ONE, revocations);
const fact = changes => [{...revoked('first', JANUARY, CESSATION), ...changes}];

const chains = [
  item('no-facts', 'counts', AT, ONE),
  item('empty-list', 'counts', AT, ONE, []),
  item('certificate-outside-the-chain', 'counts', AT, ONE, [revoked('unused', JANUARY, KEY)]),
  item('unspecified-stated', 'counts', AT, ONE, [revoked('first', JANUARY, 0)]),
  item('affiliation-changed', 'counts', AT, ONE, [revoked('first', JANUARY, AFFILIATION)]),
  item('superseded', 'counts', AT, ONE, [revoked('first', JANUARY, SUPERSEDED)]),
  item('cessation-of-operation', 'counts', AT, ONE, [revoked('first', JANUARY, CESSATION)]),
  item('no-reason', NOT_RENEWED, AT, ONE, [revoked('first', JANUARY)]),
  item('key-compromise', NOT_RENEWED, AT, ONE, [revoked('first', JANUARY, KEY)]),
  item('ca-compromise', NOT_RENEWED, AT, ONE, [revoked('first', JANUARY, CA)]),
  item('certificate-hold', NOT_RENEWED, AT, ONE, [revoked('first', JANUARY, HOLD)]),
  item('privilege-withdrawn', NOT_RENEWED, AT, ONE, [revoked('first', JANUARY, PRIVILEGE)]),
  item('aa-compromise', NOT_RENEWED, AT, ONE, [revoked('first', JANUARY, AA)]),
  item('token-one-microsecond-before-cessation', 'counts', AT, EARLIER, [revoked('first', LATEST, CESSATION)]),
  item('token-at-cessation', TOO_LATE, AT, ONE, [revoked('first', LATEST, CESSATION)]),
  item('cessation-with-an-earlier-invalidity-date', TOO_LATE, AT, ONE, [revoked('first', JANUARY, CESSATION, '2026-11-30T00:00:00Z')]),
  item('cessation-with-an-invalidity-date-after-the-token', 'counts', AT, ONE, [revoked('first', JULY, CESSATION, JANUARY)]),
  item('renewed-before-compromise', 'counts', AT, TWO, [revoked('first', JULY, KEY)]),
  item('renewed-before-revocation-without-a-reason', 'counts', AT, TWO, [revoked('first', JULY)]),
  item('renewed-before-hold', 'counts', AT, TWO, [revoked('first', JULY, HOLD)]),
  item('renewed-one-microsecond-before-revocation', 'counts', AT, evidence('operation', 'operation', 'renewedEarlier'), [revoked('first', RENEWAL, KEY)]),
  item('renewed-at-revocation', NOT_RENEWED, AT, TWO, [revoked('first', RENEWAL, KEY)]),
  item('renewed-after-revocation', NOT_RENEWED, AT, TWO, [revoked('first', MARCH, KEY)]),
  item('renewed-after-the-invalidity-date', NOT_RENEWED, AT, TWO, [revoked('first', JULY, KEY, MARCH)]),
  item('renewed-before-the-invalidity-date', 'counts', AT, TWO, [revoked('first', '2027-08-01T00:00:00Z', KEY, JULY)]),
  item('invalidity-date-after-revocation', NOT_RENEWED, AT, TWO, [revoked('first', MARCH, KEY, JULY)]),
  item('validation-one-second-before-compromise', 'counts', '2027-08-31T23:59:59Z', ONE, [revoked('first', AT, KEY)]),
  item('validation-at-compromise', NOT_RENEWED, AT, ONE, [revoked('first', AT, KEY)]),
  item('validation-at-the-invalidity-date', NOT_RENEWED, AT, ONE, [revoked('first', AFTER, KEY, AT)]),
  item('validation-one-second-before-cessation', 'counts', '2026-12-01T00:00:00Z', ONE, [revoked('first', LATEST, CESSATION)]),
  item('validation-at-cessation', TOO_LATE, LATEST, ONE, [revoked('first', LATEST, CESSATION)]),
  item('renewed-under-the-same-certificate', NOT_RENEWED, AT, evidence('operation', 'operation', 'sameCertificate'), [revoked('first', JULY, KEY)]),
  item('renewed-under-the-same-key', NOT_RENEWED, AT, evidence('operation', 'operation', 'sameKey'), [revoked('first', JULY, KEY)]),
  item('fact-for-another-certificate-of-the-key', NOT_RENEWED, AT, ONE, [revoked('firstKeyAgain', JANUARY, KEY)]),
  item('same-key-then-another-key-before-revocation', 'counts', AFTER, evidence('operation', 'operation', 'sameKey', 'sameKeyThenThird'), [revoked('first', '2028-07-01T00:00:00Z', KEY)]),
  item('same-key-then-another-key-after-revocation', NOT_RENEWED, AFTER, evidence('operation', 'operation', 'sameKey', 'sameKeyThenThird'), [revoked('first', JULY, KEY)]),
  item('middle-token-renewed-before-compromise', 'counts', AFTER, THREE, [revoked('second', '2028-07-01T00:00:00Z', KEY)]),
  item('middle-token-renewed-after-compromise', NOT_RENEWED, AFTER, THREE, [revoked('second', '2028-03-01T00:00:00Z', KEY)]),
  item('middle-token-after-superseded', TOO_LATE, AFTER, THREE, [revoked('second', '2027-05-01T00:00:00Z', SUPERSEDED)]),
  item('last-token-compromised', NOT_RENEWED, AT, TWO, [revoked('second', JULY, KEY)]),
  item('last-token-superseded', 'counts', AT, TWO, [revoked('second', JULY, SUPERSEDED)]),
  item('second-fact-decides', NOT_RENEWED, AT, TWO, [revoked('first', JULY, KEY), revoked('second', JULY, KEY)]),
  item('two-facts-for-one-certificate', NOT_RENEWED, AT, ONE, [revoked('first', JANUARY, CESSATION), revoked('first', JANUARY, KEY)]),
  item('two-facts-in-the-other-order', NOT_RENEWED, AT, ONE, [revoked('first', JANUARY, KEY), revoked('first', JANUARY, CESSATION)]),
  item('later-compromise-first', NOT_RENEWED, AT, TWO, [revoked('first', JULY, KEY), revoked('first', MARCH, KEY)]),
  item('earlier-compromise-first', NOT_RENEWED, AT, TWO, [revoked('first', MARCH, KEY), revoked('first', JULY, KEY)]),
  item('later-cessation-first', TOO_LATE, AT, ONE, [revoked('first', JANUARY, CESSATION), revoked('first', LATEST, CESSATION)]),
  item('earlier-cessation-first', TOO_LATE, AT, ONE, [revoked('first', LATEST, CESSATION), revoked('first', JANUARY, CESSATION)]),
  item('both-rules-fail', TOO_LATE, AT, ONE, [revoked('first', LATEST, CESSATION), revoked('first', JANUARY, KEY)]),
  item('both-rules-fail-in-the-other-order', TOO_LATE, AT, ONE, [revoked('first', JANUARY, KEY), revoked('first', LATEST, CESSATION)]),
  item('token-at-compromise', NOT_RENEWED, AT, ONE, [revoked('first', LATEST, KEY)]),
  item('superseded-for-another-certificate-of-the-key', 'counts', AT, ONE, [revoked('firstKeyAgain', LATEST, SUPERSEDED)]),
  item('renewal-after-its-own-cessation', TOO_LATE, AT, TWO, [revoked('first', JULY, KEY), revoked('second', '2027-05-01T00:00:00Z', CESSATION)]),
  item('root-not-trusted-first', 'root-not-trusted', AT, {...ONE, trusted: []}, [revoked('first', JANUARY, KEY)]),
  item('form-before-the-chain', 'revocation-form', AT, {...ONE, trusted: []}, [{}]),
  form('null', null),
  form('object-in-place-of-the-list', {}),
  form('null-entry', [null]),
  form('list-entry', [[]]),
  form('unknown-member', fact({source: 'crl'})),
  form('no-certificate', [{revokedAt: JANUARY, reason: CESSATION}]),
  form('not-a-certificate', fact({certificate: 'notACertificate'})),
  form('byte-after-the-certificate', fact({certificate: 'trailingByte'})),
  form('no-revocation-time', [{certificate: 'first', reason: CESSATION}]),
  form('time-without-a-zone', fact({revokedAt: '2027-01-01T00:00:00'})),
  form('time-with-a-fraction', fact({revokedAt: '2027-01-01T00:00:00.5Z'})),
  form('impossible-day', fact({revokedAt: '2027-02-30T00:00:00Z'})),
  form('hour-24', fact({revokedAt: '2027-01-01T24:00:00Z'})),
  form('year-of-six-digits', fact({revokedAt: '+010000-01-01T00:00:00Z'})),
  form('month-of-one-digit', fact({revokedAt: '2027-1-01T00:00:00Z'})),
  form('null-invalidity-date', fact({invalidityDate: null})),
  form('impossible-invalidity-date', fact({invalidityDate: '2027-02-30T00:00:00Z'})),
  form('null-reason', fact({reason: null})),
  form('reason-as-text', fact({reason: '5'})),
  form('reason-with-a-fraction', fact({reason: 4.5})),
  form('reason-below-zero', fact({reason: -1})),
  form('reason-7', fact({reason: 7})),
  form('reason-8-remove-from-crl', fact({reason: 8})),
  form('reason-11', fact({reason: 11})),
];

const FEBRUARY = '2027-02-01T00:00:00Z', LATER = '2027-01-20T00:00:00Z', RSA_RENEWAL = '2027-01-10T00:00:01Z';
const over = name => evidence('snapshotAndRoot', name);
const firstToken = [
  item('rsa-no-facts', 'counts', FEBRUARY),
  item('rsa-another-certificate', 'counts', FEBRUARY, undefined, [revoked('unused', LATER, KEY)]),
  item('rsa-compromised', 'no-renewal', FEBRUARY, undefined, [revoked('rsa', LATER, KEY)]),
  item('rsa-no-reason', 'no-renewal', FEBRUARY, undefined, [revoked('rsa', LATER)]),
  item('rsa-another-certificate-of-the-key', 'no-renewal', FEBRUARY, undefined, [revoked('rsaKeyAgain', LATER, KEY)]),
  item('rsa-token-at-compromise', 'no-renewal', FEBRUARY, undefined, [revoked('rsa', '2026-11-27T01:33:41Z', KEY)]),
  item('rsa-superseded', 'counts', FEBRUARY, undefined, [revoked('rsa', LATER, SUPERSEDED)]),
  item('rsa-token-one-second-before-superseded', 'counts', FEBRUARY, undefined, [revoked('rsa', '2026-11-27T01:33:42Z', SUPERSEDED)]),
  item('rsa-token-at-superseded', TOO_LATE, FEBRUARY, undefined, [revoked('rsa', '2026-11-27T01:33:41Z', SUPERSEDED)]),
  item('rsa-token-after-superseded-with-a-renewal', TOO_LATE, FEBRUARY, over('rsaRenewed'), [revoked('rsa', '2026-11-27T01:33:41Z', SUPERSEDED)]),
  item('rsa-validation-one-second-before-compromise', 'counts', '2027-01-19T23:59:59Z', undefined, [revoked('rsa', LATER, KEY)]),
  item('rsa-validation-at-compromise', 'no-renewal', LATER, undefined, [revoked('rsa', LATER, KEY)]),
  item('rsa-renewed-before-compromise', 'counts', FEBRUARY, over('rsaRenewed'), [revoked('rsa', LATER, KEY)]),
  item('rsa-renewed-one-microsecond-before-compromise', 'counts', FEBRUARY, over('rsaRenewedEarlier'), [revoked('rsa', RSA_RENEWAL, KEY)]),
  item('rsa-renewed-at-compromise', 'after-the-deadline', FEBRUARY, over('rsaRenewed'), [revoked('rsa', RSA_RENEWAL, KEY)]),
  item('rsa-renewed-after-the-invalidity-date', 'after-the-deadline', FEBRUARY, over('rsaRenewed'), [revoked('rsa', LATER, KEY, '2027-01-05T00:00:00Z')]),
  item('rsa-renewed-after-superseded', 'counts', FEBRUARY, over('rsaRenewed'), [revoked('rsa', '2027-01-05T00:00:00Z', SUPERSEDED)]),
  item('rsa-compromise-after-the-deadline', 'after-the-deadline', AT, over('rsaRenewedLate'), [revoked('rsa', '2027-05-01T00:00:00Z', KEY)]),
  item('rsa-first-of-two-compromises', 'after-the-deadline', FEBRUARY, over('rsaRenewed'), [revoked('rsa', '2027-01-05T00:00:00Z', KEY), revoked('rsaKeyAgain', LATER, KEY)]),
  item('rsa-first-of-two-compromises-in-the-other-order', 'after-the-deadline', FEBRUARY, over('rsaRenewed'), [revoked('rsaKeyAgain', LATER, KEY), revoked('rsa', '2027-01-05T00:00:00Z', KEY)]),
  item('rsa-superseded-for-another-certificate-of-the-key', 'counts', FEBRUARY, undefined, [revoked('rsaKeyAgain', '2026-11-27T01:33:41Z', SUPERSEDED)]),
  item('rsa-renewal-compromised', NOT_RENEWED, FEBRUARY, over('rsaRenewed'), [revoked('second', LATER, KEY)]),
  item('rsa-form', 'revocation-form', FEBRUARY, undefined, [{}]),
];
const checkpoint = (id, previous, current, revocations) => ({id, validationTime: AT,
  previous: evidence('previousCheckpoint', 'previousCheckpoint'),
  current: evidence('currentCheckpoint', 'currentCheckpoint'),
  ...(revocations && {revocations}), expected: {previous, current}});

const text = value => value.toString('base64');
const vector = {
  scope: 'Decisions on timestamp tokens when the caller knows that a TSA certificate was revoked. The caller supplies each revocation as a fact; no CRL or OCSP response is read. The covered records are those of merged vectors. A test signer issued the ML-DSA-87 tokens and chose every genTime; no TSA took part, and no certificate was revoked. The rules belong to this component. No RSA or Ed25519 signature was made for this vector.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  operationDeadline: load('timestamp-token-chain.json').classicalDeadline,
  firstTokenLatest: '2026-11-27T01:33:41Z',
  rules: {
    'revocation-form': 'The facts are a list of revocations with a certificate, a time and, if known, a reason code and an invalidity date.',
    'token-after-revocation': 'If the stated reason is 0, 3, 4 or 5, the latest time of each token under the revoked certificate is before the limit.',
    'not-renewed-before-revocation': 'For another reason, or none, each token under the key of the revoked certificate is covered by the next token, whose latest time is before the limit.',
  },
  certificatesDerBase64: Object.fromEntries(Object.entries(certificates).map(([name, value]) => [name, text(value)])),
  rootsDerBase64: {root: text(issuer.certificate)},
  recordsBase64: Object.fromEntries(Object.entries(records).map(([name, value]) => [name, text(value)])),
  tokens,
  chains,
  firstToken,
  checkpoints: [
    checkpoint('checkpoints-no-facts', 'counts', 'counts'),
    checkpoint('checkpoints-one-compromised', NOT_RENEWED, 'counts', [revoked('first', JANUARY, KEY)]),
    checkpoint('checkpoints-the-other-compromised', 'counts', NOT_RENEWED, [revoked('second', JANUARY, KEY)]),
  ],
};
writeFileSync(process.argv[2] ?? new URL('../vectors/timestamp-certificate-revoked.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n');
