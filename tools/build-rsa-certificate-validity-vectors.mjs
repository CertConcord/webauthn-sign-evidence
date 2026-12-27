// Builds vectors/rsa-timestamp-certificate-validity.json: whether the RSA timestamp token of the
// outer snapshot is from the validity period of its two certificates. The RSA roots are copies of
// the stored one with other times. The caller configures the root, so they need no signature, and
// no RSA signature is made. The renewals are ML-DSA-87 tokens whose keys exist only in memory, so a
// rebuild yields a new test root and new, equally valid tokens. An optional argument names another
// output file.
import {X509Certificate} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {elements} from '../reference/fixed-timestamp-token.mjs';
import {parts, seq} from './changed-certificates.mjs';
import {generalizedTime, issue, newRoot, newSigner, utcTime} from './synthetic-timestamp.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url)));
const renewal = load('first-token-renewal.json'), responses = load('optional-jws-response.json');
const [storedRoot, signer] = [responses.testRootPem, responses.testLeafPem].map(pem => new X509Certificate(pem));
const iso = text => new Date(text).toISOString().slice(0, 19) + 'Z';
const compact = time => time.replace(/[-:T]/g, '');
const periodOf = ({validFrom, validTo}) => [validFrom, validTo].map(iso);

const GEN_TIME = '2026-11-27T01:33:40Z', LATEST = '2026-11-27T01:33:41Z';
const [START, END] = periodOf(storedRoot);
const second = value => `2026-11-27T01:33:${value}Z`;
const rootPeriods = {
  stored: [START, END],
  'starts-one-second-before-gen-time': [second(39), END],
  'starts-at-gen-time': [GEN_TIME, END],
  'starts-one-second-after-gen-time': [LATEST, END],
  'starts-one-day-after-gen-time': ['2026-11-28T01:33:40Z', END],
  'starts-in-1950': ['1950-01-01T00:00:00Z', END],
  'starts-in-2049': ['2049-12-31T23:59:59Z', '2060-01-01T00:00:00Z'],
  'starts-in-2050': ['2050-01-01T00:00:00Z', '2060-01-01T00:00:00Z'],
  'ends-at-latest-time': [START, LATEST],
  'ends-one-second-after-latest-time': [START, second(42)],
  'ends-at-gen-time': [START, GEN_TIME],
  'ends-in-2050': [START, '2050-01-01T00:00:00Z'],
};
// RFC 5280 requires UTCTime through 2049 and GeneralizedTime from 2050.
const time = value => value < '2050' ? utcTime(compact(value).slice(2)) : generalizedTime(compact(value));
function withPeriod(period) {
  const [signed, ...rest] = parts(elements(storedRoot.raw)[0].content);
  return seq(seq(...parts(elements(signed)[0].content).toSpliced(4, 1, seq(...period.map(time)))), ...rest);
}
const rsaRoots = Object.fromEntries(Object.entries(rootPeriods).filter(([name]) => name !== 'stored')
  .map(([name, period]) => [name, withPeriod(period)]));

const validity = [utcTime('261101000000Z'), utcTime('271201000000Z')];
const authority = newRoot({validity}), issuer = newSigner({issuer: authority, serial: '20', ownKey: true, validity});
const JANUARY = '20270110000000Z', EARLY = '20261127013339Z';
const recordsBase64 = {}, tokens = {};
let serial = 0x700;
// A renewal over the snapshot and one of the roots
function renew(name, root, genTime) {
  let covered = Buffer.from(renewal.covered.snapshotAndRoot.bytesBase64, 'base64'), record = 'snapshotAndRoot';
  if (root !== 'stored') {
    record = root;
    covered = Buffer.from(JSON.stringify({...JSON.parse(covered),
      timestampRootCertificateDerBase64: rsaRoots[root].toString('base64')}), 'utf8');
    recordsBase64[record] = covered.toString('base64');
  }
  tokens[name] = {record, ...issue(covered, genTime, (serial++).toString(16).padStart(4, '0'), undefined,
    {signer: issuer})};
}
renew('over-the-stored-root', 'stored', JANUARY);
for (const name of ['starts-at-gen-time', 'starts-one-second-after-gen-time', 'ends-at-latest-time',
  'ends-at-gen-time', 'ends-in-2050']) renew(name, name, JANUARY);
renew('early-ends-at-latest-time', 'ends-at-latest-time', EARLY);
renew('early-ends-at-gen-time', 'ends-at-gen-time', EARLY);

const OUTSIDE = 'first-token-outside-its-certificates';
const DECEMBER = '2026-12-01T00:00:00Z', JUNE = '2027-06-01T00:00:00Z';
const alone = (id, rsaRoot, validationTime, expected, more) => ({id, rsaRoot, validationTime, ...more, expected});
const renewed = (id, rsaRoot, token, expected) => ({id, rsaRoot, validationTime: JUNE,
  evidence: {record: tokens[token].record, chain: [{token}], root: 'root', trusted: ['root']}, expected});
// Reason 4: only tokens from before the revocation stay valid.
const revoked = {revocations: [{certificate: 'rsa', revokedAt: second(20), reason: 4}]};
const cases = [
  alone('stored-period', 'stored', DECEMBER, 'counts'),
  ...[['starts-one-second-before-gen-time', 'counts'], ['starts-at-gen-time', 'counts'],
    ['starts-one-second-after-gen-time', OUTSIDE], ['starts-one-day-after-gen-time', OUTSIDE],
    ['starts-in-1950', 'counts'], ['starts-in-2049', OUTSIDE], ['starts-in-2050', OUTSIDE]]
    .map(([name, expected]) => alone(name, name, DECEMBER, expected)),
  alone('ends-at-latest-time', 'ends-at-latest-time', LATEST, 'counts'),
  alone('ends-one-second-after-latest-time', 'ends-one-second-after-latest-time', LATEST, 'counts'),
  alone('ends-at-gen-time', 'ends-at-gen-time', GEN_TIME, OUTSIDE),
  alone('ends-at-gen-time-validated-later', 'ends-at-gen-time', DECEMBER, OUTSIDE),
  alone('ends-at-latest-time-validated-later', 'ends-at-latest-time', second(42), 'no-renewal'),
  alone('ends-in-2050', 'ends-in-2050', DECEMBER, 'counts'),
  renewed('renewed-starts-at-gen-time', 'starts-at-gen-time', 'starts-at-gen-time', 'counts'),
  renewed('renewed-starts-one-second-after-gen-time', 'starts-one-second-after-gen-time',
    'starts-one-second-after-gen-time', OUTSIDE),
  renewed('renewed-ends-at-latest-time', 'ends-at-latest-time', 'early-ends-at-latest-time', 'counts'),
  renewed('renewed-ends-at-gen-time', 'ends-at-gen-time', 'early-ends-at-gen-time', OUTSIDE),
  renewed('renewed-after-the-end-of-the-root', 'ends-at-latest-time', 'ends-at-latest-time', 'after-the-deadline'),
  renewed('renewed-ends-in-2050', 'ends-in-2050', 'ends-in-2050', 'counts'),
  renewed('renewed-over-the-stored-root', 'starts-at-gen-time', 'over-the-stored-root', 'root-not-covered'),
  alone('before-gen-time-and-outside', 'starts-one-second-after-gen-time', second(39), 'before-the-first-token'),
  alone('at-gen-time-and-outside', 'starts-one-second-after-gen-time', GEN_TIME, OUTSIDE),
  alone('revoked-and-outside', 'starts-one-second-after-gen-time', DECEMBER, OUTSIDE, revoked),
  alone('revoked-and-within', 'starts-at-gen-time', DECEMBER, 'token-after-revocation', revoked),
  alone('after-the-deadline-and-outside', 'starts-one-second-after-gen-time', JUNE, OUTSIDE),
  alone('after-the-deadline-and-within', 'starts-at-gen-time', JUNE, 'no-renewal'),
  renewed('renewed-over-the-stored-root-and-outside', 'starts-one-second-after-gen-time', 'over-the-stored-root', OUTSIDE),
];
const older = (id, rsaRoot, token, expected) => ({id: 'older-caller-' + id, rsaRoot,
  renewal: token && {record: tokens[token].record, token}, expected});
const SIGNER = periodOf(signer);
const period = (id, signerPeriod, rootPeriod, expected) => ({id, signerPeriod, rootPeriod, expected});

const vector = {
  scope: 'Whether the RSA timestamp token of the outer snapshot is from the validity period of its TSA certificate and of the RSA root. The roots are copies of the stored root with another period, and the signature of a root is not checked. A test signer issued the ML-DSA-87 renewals and chose every genTime; no TSA took part. No RSA or Ed25519 signature was made for this vector.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  genTime: GEN_TIME,
  latestTime: LATEST,
  rules: {
    'before-the-first-token': 'The validation time is not before the genTime of the RSA token.',
    [OUTSIDE]: 'The genTime of the RSA token is not before the start of either RSA certificate, and its latest time is not after the end of either.',
    'token-after-revocation': 'With reason 4, the latest time of the token is before the revocation of its certificate.',
    'no-renewal': 'Without a renewal, the validation time is before the deadline and not after the end of either RSA certificate.',
    'root-not-covered': 'The renewal record holds the RSA root that the caller has configured.',
    'after-the-deadline': 'The latest time of the renewal is before the deadline and before the end of both RSA certificates.',
    'renewal-too-late': 'The same rule in the caller without a validation time.',
  },
  certificatePeriods: {rsa: SIGNER},
  rootPeriods,
  certificatesDerBase64: {rsa: signer.raw.toString('base64')},
  rsaRootsDerBase64: Object.fromEntries(Object.entries(rsaRoots).map(([name, value]) => [name, value.toString('base64')])),
  rootsDerBase64: {root: authority.certificate.toString('base64')},
  recordsBase64,
  tokens,
  cases,
  withoutValidationTime: [
    older('starts-at-gen-time', 'starts-at-gen-time', 'starts-at-gen-time', 'counts'),
    older('starts-one-second-after-gen-time', 'starts-one-second-after-gen-time', 'starts-one-second-after-gen-time', OUTSIDE),
    older('ends-at-latest-time', 'ends-at-latest-time', 'ends-at-latest-time', 'renewal-too-late'),
    older('ends-at-gen-time', 'ends-at-gen-time', 'ends-at-gen-time', OUTSIDE),
    older('without-renewal', 'starts-at-gen-time', null, 'no-renewal'),
    older('without-renewal-and-outside', 'starts-one-second-after-gen-time', null, OUTSIDE),
    // The stored second RSA token, as in the vector of the older caller
    {id: 'older-caller-not-post-quantum-and-outside', rsaRoot: 'starts-one-second-after-gen-time',
      renewal: 'later-timestamp.json', expected: OUTSIDE},
  ],
  periods: [
    period('signer-starts-at-gen-time', [GEN_TIME, SIGNER[1]], [START, END], true),
    period('signer-starts-one-second-after-gen-time', [LATEST, SIGNER[1]], [START, END], false),
    period('signer-ends-at-latest-time', [SIGNER[0], LATEST], [START, END], true),
    period('signer-ends-at-gen-time', [SIGNER[0], GEN_TIME], [START, END], false),
    period('root-starts-one-second-after-gen-time', SIGNER, [LATEST, END], false),
    period('root-ends-at-gen-time', SIGNER, [START, GEN_TIME], false),
  ],
};
writeFileSync(process.argv[2] ?? new URL('../vectors/rsa-timestamp-certificate-validity.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
