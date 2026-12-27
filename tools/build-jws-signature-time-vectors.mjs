// Builds vectors/jws-signature-at-a-validation-time.json: whether the Ed25519 signature of the
// compact JWS in the outer snapshot, and the RSA token beside it, count at a validation time with
// the same evidence. The records hold bytes of earlier vectors, and only the ML-DSA-87 tokens are
// new. Their keys exist only in memory, so a rebuild yields new roots and new, equally valid
// tokens. An optional argument names another output file.
import {readFileSync, writeFileSync} from 'node:fs';
import {issue, newRoot, newSigner, utcTime} from './synthetic-timestamp.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const base64 = value => Buffer.from(value, 'base64');
const renewal = load('first-token-renewal.json'), revoked = load('timestamp-certificate-revoked.json');
// A copy of the RSA root with another end, which is before every token of this vector but two.
const EARLY_ROOT = 'ends-one-second-after-latest-time';
const earlyRoot = load('rsa-timestamp-certificate-validity.json').rsaRootsDerBase64[EARLY_ROOT];

// The certificates of the first root end on 2027-12-01, and those of the second one later. The
// certificate of noonSigner starts at noon on 2026-11-30.
const END = utcTime('271201000000Z');
const first = newRoot({validity: [utcTime('261101000000Z'), END]});
const laterPeriod = [utcTime('270601000000Z'), utcTime('371201000000Z')];
const second = newRoot({validity: laterPeriod});
const signerFrom = (issuer, serial, validity) => newSigner({issuer, serial, ownKey: true, validity});
const signer = signerFrom(first, '41', [utcTime('261101000000Z'), END]);
const noonSigner = signerFrom(first, '42', [utcTime('261130120000Z'), END]);
const laterSigner = signerFrom(second, '43', laterPeriod);

const {snapshotAndRoot, snapshotRootAndJwsKey, snapshotOnly, otherSnapshot, otherRoot} = Object.fromEntries(
  Object.entries(renewal.covered).map(([name, {bytesBase64}]) => [name, base64(bytesBase64)]));
const complete = JSON.parse(snapshotRootAndJwsKey);
const jwsPublicKeySpkiDerBase64 = complete.jwsPublicKeySpkiDerBase64;
const withoutRoot = {...complete};
delete withoutRoot.timestampRootCertificateDerBase64;
const records = Object.fromEntries(Object.entries({
  anotherJwsKey: {...complete, jwsPublicKeySpkiDerBase64:
    Buffer.from(load('direct-input.json').publicKeySpkiDerHex, 'hex').toString('base64')},
  otherSnapshotAndJwsKey: {...JSON.parse(otherSnapshot), jwsPublicKeySpkiDerBase64},
  otherRootAndJwsKey: {...JSON.parse(otherRoot), jwsPublicKeySpkiDerBase64},
  withoutRoot,
  earlyRootAndJwsKey: {...complete, timestampRootCertificateDerBase64: earlyRoot},
}).map(([name, value]) => [name, Buffer.from(JSON.stringify(value), 'utf8')]));

const covered = {snapshotAndRoot, snapshotRootAndJwsKey, snapshotOnly, otherSnapshot, ...records};
const tokens = {};
let serial = 0x900;
const token = (name, record, genTime, by = signer) => {
  tokens[name] = issue(covered[record] ?? records[record], genTime,
    (serial++).toString(16).padStart(4, '0'), undefined, {signer: by});
};
const FULL = 'snapshotRootAndJwsKey', DECEMBER = '20261201000000Z';
for (const record of Object.keys(covered)) token(record, record, DECEMBER);
token('beforeTheDeadline', FULL, '20261201235958.999999Z');
token('atTheDeadline', FULL, '20261201235959Z');
token('afterTheDeadline', FULL, '20261210000000Z');
token('beforeTheRsaToken', FULL, '20261127013338.999999Z');
token('withTheRsaToken', FULL, '20261127013339Z');
token('atTheStart', FULL, '20261130120000Z', noonSigner);
token('beforeTheStart', FULL, '20261130115959.999999Z', noonSigner);
for (const [name, genTime] of [['renewed', '20271101000000Z'], ['renewedTooLate', '20271201000000Z']]) {
  records[name] = Buffer.from(JSON.stringify({format: 'synthetic-token-renewal-record-v1',
    tokenDerBase64: tokens[FULL].tokenDerBase64,
    rootCertificateDerBase64: first.certificate.toString('base64')}), 'utf8');
  token(name, name, genTime, laterSigner);
}

const over = (record, name = record) => ({record, chain: [{token: name}], root: 'first', trusted: ['first']});
const renewedBy = name => ({record: FULL, chain: [{token: FULL}, {token: name, record: name}],
  root: 'second', trusted: ['first', 'second']});
const DAY = '2026-12-15T00:00:00Z', LATER = '2027-09-01T00:00:00Z', ENDED = '2028-06-01T00:00:00Z';
const JANUARY = '2027-01-01T00:00:00Z', NOVEMBER = '2027-11-15T00:00:00Z';
const COUNTS = 'counts', KEY = 'jws-key-not-covered', SNAPSHOT = 'snapshot-not-covered';
const ROOT = 'root-not-covered', NOT_RENEWED = 'not-renewed-before-revocation';
const FORM = 'revocation-form', REVOKED = 'token-after-revocation', ENDS = 'certificates-ended';
const item = (id, validationTime, evidence, jwsSignature, firstToken = jwsSignature, revocations) => ({id,
  validationTime, ...(evidence && {evidence}), ...(revocations && {revocations}),
  expected: {jwsSignature, firstToken}});
const fact = (certificate, revokedAt, reason) => [{certificate, revokedAt, ...(reason !== undefined && {reason})}];
const reason = (code, expected) => item(`reason-${code}-after-the-token`, LATER, over(FULL), expected, expected,
  fact('signer', JANUARY, code));

const cases = [
  item('with-the-jws-key', DAY, over(FULL), COUNTS),
  item('no-evidence-before-the-deadline', '2026-12-01T12:00:00Z', undefined, 'no-coverage', COUNTS),
  item('no-evidence-later', LATER, undefined, 'no-coverage', 'no-renewal'),
  item('at-the-gen-time', '2026-12-01T00:00:00Z', over(FULL), COUNTS),
  item('one-second-before-the-gen-time', '2026-11-30T23:59:59Z', over(FULL), 'before-the-last-token'),
  item('at-the-end-of-the-certificates', '2027-12-01T00:00:00Z', over(FULL), COUNTS),
  item('one-second-after-the-certificates', '2027-12-01T00:00:01Z', over(FULL), ENDS),
  item('renewed', ENDED, renewedBy('renewed'), COUNTS),
  item('renewed-too-late', ENDED, renewedBy('renewedTooLate'), 'renewed-too-late'),
  item('one-microsecond-before-the-deadline', DAY, over(FULL, 'beforeTheDeadline'), COUNTS),
  item('at-the-deadline', DAY, over(FULL, 'atTheDeadline'), 'after-the-deadline', COUNTS),
  item('after-the-deadline', DAY, over(FULL, 'afterTheDeadline'), 'after-the-deadline', COUNTS),
  item('at-the-start-of-the-certificates', DAY, over(FULL, 'atTheStart'), COUNTS),
  item('one-microsecond-before-the-certificates', DAY, over(FULL, 'beforeTheStart'), 'outside-its-certificates'),
  item('without-the-jws-key', DAY, over('snapshotAndRoot'), KEY, COUNTS),
  item('another-jws-key', DAY, over('anotherJwsKey'), KEY, COUNTS),
  item('snapshot-alone', DAY, over('snapshotOnly'), KEY, ROOT),
  item('another-snapshot', DAY, over('otherSnapshotAndJwsKey'), SNAPSHOT),
  item('another-rsa-root', DAY, over('otherRootAndJwsKey'), COUNTS, ROOT),
  {...item('rsa-root-ended-before-the-token', DAY, over('earlyRootAndJwsKey'), COUNTS, 'after-the-deadline'), rsaRoot: EARLY_ROOT},
  item('record-without-a-root', DAY, over('withoutRoot'), SNAPSHOT),
  item('root-not-trusted', DAY, {...over(FULL), trusted: []}, 'root-not-trusted'),
  ...[0, 3, 4, 5].map(code => reason(code, COUNTS)),
  ...[1, 2, 6, 9, 10].map(code => reason(code, NOT_RENEWED)),
  item('no-reason-after-the-token', LATER, over(FULL), NOT_RENEWED, NOT_RENEWED, fact('signer', JANUARY)),
  item('superseded-before-the-token', LATER, over(FULL), REVOKED, REVOKED, fact('signer', '2026-11-30T00:00:00Z', 4)),
  item('validation-before-the-revocation', DAY, over(FULL), COUNTS, COUNTS, fact('signer', JANUARY, 1)),
  item('renewed-before-the-compromise', NOVEMBER, renewedBy('renewed'), COUNTS, COUNTS,
    fact('signer', '2027-11-10T00:00:00Z', 1)),
  item('renewed-after-the-compromise', NOVEMBER, renewedBy('renewed'), NOT_RENEWED, NOT_RENEWED,
    fact('signer', '2027-06-15T00:00:00Z', 1)),
  item('rsa-certificate-compromised', DAY, over(FULL), COUNTS, 'after-the-deadline', fact('rsa', '2026-11-28T00:00:00Z', 1)),
  item('rsa-certificate-superseded-before-its-token', DAY, over(FULL), COUNTS, REVOKED,
    fact('rsa', '2026-11-27T00:00:00Z', 4)),
  item('fact-of-a-wrong-form', DAY, over(FULL), FORM, FORM, [{}]),
  // The genTime of the RSA token is 2026-11-27T01:33:40Z, and the accuracy of the others is one second.
  item('before-the-rsa-token', DAY, over(FULL, 'beforeTheRsaToken'), COUNTS, 'earlier-than-the-first-token'),
  item('with-the-rsa-token', DAY, over(FULL, 'withTheRsaToken'), COUNTS),
  item('rsa-token-alone', DAY, undefined, 'no-coverage', COUNTS),
  item('validation-before-the-rsa-token', '2026-11-27T01:33:39Z', over(FULL, 'beforeTheRsaToken'), COUNTS,
    'before-the-first-token'),
  // Two rules fail in the caller for the JWS signature.
  item('no-evidence-and-form', DAY, undefined, 'no-coverage', FORM, [{}]),
  item('another-snapshot-without-the-key', DAY, over('otherSnapshot'), SNAPSHOT),
  item('another-snapshot-after-the-certificates', ENDED, over('otherSnapshotAndJwsKey'), SNAPSHOT),
  item('another-snapshot-and-form', DAY, over('otherSnapshotAndJwsKey'), SNAPSHOT, FORM, [{}]),
  item('without-the-key-after-the-certificates', ENDED, over('snapshotAndRoot'), KEY, ENDS),
  item('without-the-key-and-form', DAY, over('snapshotAndRoot'), KEY, FORM, [{}]),
];

const text = value => value.toString('base64');
const vector = {
  scope: 'Whether the Ed25519 signature of the compact JWS in the frozen outer snapshot counts at a validation time, and whether the RSA token in that snapshot counts with the same evidence. A test signer issued the ML-DSA-87 tokens and chose every genTime; no TSA took part, and no certificate was revoked. No RSA or Ed25519 signature was made for this vector. The rules belong to this component.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  jwsDeadline: renewal.jwsDeadline,
  timestampDeadline: renewal.timestampDeadline,
  rules: {
    'no-coverage': 'The caller has no evidence for the JWS signature.',
    [SNAPSHOT]: 'The covered bytes do not hold the exact outer snapshot.',
    [KEY]: 'The covered bytes do not hold the exact public key of the JWS.',
  },
  certificatesDerBase64: {signer: text(signer.certificate), rsa: revoked.certificatesDerBase64.rsa},
  rootsDerBase64: {first: text(first.certificate), second: text(second.certificate)},
  recordsBase64: Object.fromEntries(Object.entries(records).map(([name, value]) => [name, text(value)])),
  tokens,
  cases,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/jws-signature-at-a-validation-time.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
