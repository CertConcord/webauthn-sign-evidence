// Builds vectors/operation-record-content.json: whether an ML-DSA-87 timestamp token over an
// operation record covers the listed Ed25519 signature, by an example caller without a validation
// time and by one with it. The records are changed copies of operation-evidence.json, and only the
// ML-DSA-87 tokens are new. Their keys exist only in memory, so a rebuild yields new roots and
// new, equally valid tokens. An optional argument names another output file.
import {readFileSync, writeFileSync} from 'node:fs';
import {issue, newRoot, newSigner, utcTime} from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const operation = read('operation-evidence.json'), jws = JSON.parse(read('optional-jws.json'));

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

const {signatureHex, tbsHex} = JSON.parse(operation).signingOperation;
const {cosePublicKeyHex} = JSON.parse(operation).keyGeneration;
const PREFIX = 'a4010103272006215820';
// Flips the last bit of a hex value.
const lastBit = value => value.slice(0, -2) + (parseInt(value.slice(-2), 16) ^ 1).toString(16).padStart(2, '0');
function changed(change, indent) {
  const record = JSON.parse(operation);
  return Buffer.from(JSON.stringify(change(record) ?? record, null, indent), 'utf8');
}
const withKey = value => changed(({keyGeneration}) => { keyGeneration.cosePublicKeyHex = value; });
const withContent = value => changed(({signingOperation}) => { signingOperation.tbsHex = value; });
const reversed = value => value === null || typeof value !== 'object' ? value :
  Object.fromEntries(Object.entries(value).reverse().map(([name, member]) => [name, reversed(member)]));
const otherKey = PREFIX + jws.publicKeySpkiDerHex.slice(24);

const records = {
  reordered: changed(reversed, '\t'),
  anotherKey: withKey(otherKey),
  oneBitOfTheKey: withKey(lastBit(cosePublicKeyHex)),
  // COSE algorithm -19 in place of -8.
  anotherKeyAlgorithm: withKey('a4010103322006215820' + cosePublicKeyHex.slice(PREFIX.length)),
  anotherContent: withContent(lastBit(tbsHex)),
  longerContent: withContent(tbsHex + '00'),
  shorterContent: withContent(tbsHex.slice(0, -2)),
  anotherKeyAndContent: changed(({keyGeneration, signingOperation}) => {
    keyGeneration.cosePublicKeyHex = otherKey;
    signingOperation.tbsHex = lastBit(tbsHex);
  }),
  // The bytes of the other record in timestamp-coverage.json, with the signature of the stored JWS.
  anotherSignature: Buffer.from(operation.toString('utf8').replaceAll(signatureHex, jws.signatureHex), 'utf8'),
  withoutTheKey: changed(({keyGeneration}) => { delete keyGeneration.cosePublicKeyHex; }),
  withoutTheContent: changed(({signingOperation}) => { delete signingOperation.tbsHex; }),
  withoutTheSignature: changed(({signingOperation}) => { delete signingOperation.signatureHex; }),
  signatureAlone: Buffer.from(signatureHex, 'hex'),
  signatureRepeated: Buffer.from(operation.toString('utf8').replaceAll(`"${signatureHex}"`,
    `"${signatureHex}", "signatureHex": "${signatureHex}"`), 'utf8'),
  anotherAlgorithmName: changed(({keyGeneration}) => { keyGeneration.signingAlgorithm = 'Ed448'; }),
  anotherCredential: changed(({keyGeneration}) => {
    keyGeneration.credentialIdHex = '05060708';
    keyGeneration.keyHandleHex = 'a1b2c3d5';
  }),
  anotherPolicy: changed(({keyGeneration, signingOperation}) => {
    keyGeneration.attestation = {status: 'packed', objectHex: '00'};
    keyGeneration.requestedPolicy.requireAttestation = false;
    signingOperation.clientClaims.userVerification = false;
  }),
};

const tokens = {};
let serial = 0xa00;
const token = (name, record, genTime, by = signer) => {
  tokens[name] = issue(record === 'operation' ? operation : records[record], genTime,
    (serial++).toString(16).padStart(4, '0'), undefined, {signer: by});
};
const DECEMBER = '20261201000000Z';
for (const record of ['operation', ...Object.keys(records)]) token(record, record, DECEMBER);
token('beforeTheDeadline', 'operation', '20261201235958.999999Z');
token('atTheDeadline', 'operation', '20261201235959Z');
token('atTheStart', 'operation', '20261130120000Z', noonSigner);
token('beforeTheStart', 'operation', '20261130115959.999999Z', noonSigner);
for (const [name, genTime] of [['renewed', '20271101000000Z'], ['renewedTooLate', '20271201000000Z']]) {
  records[name] = Buffer.from(JSON.stringify({format: 'synthetic-token-renewal-record-v1',
    tokenDerBase64: tokens.operation.tokenDerBase64,
    rootCertificateDerBase64: first.certificate.toString('base64')}), 'utf8');
  token(name, name, genTime, laterSigner);
}

const over = (record, name = record) => ({record, chain: [{token: name}], root: 'first', trusted: ['first']});
const renewedBy = name => ({record: 'operation', chain: [{token: 'operation'}, {token: name, record: name}],
  root: 'second', trusted: ['first', 'second']});
const DAY = '2026-12-15T00:00:00Z', LATER = '2027-09-01T00:00:00Z', ENDED = '2028-06-01T00:00:00Z';
const JANUARY = '2027-01-01T00:00:00Z', NOVEMBER = '2027-11-15T00:00:00Z';
const COUNTS = 'counts', CONTENT = 'content-not-covered', NOT_RENEWED = 'not-renewed-before-revocation';
const STORED = over('operation');
const item = (id, validationTime, evidence, withoutAValidationTime, atTheValidationTime, revocations) => ({id,
  validationTime, ...(evidence && {evidence}), ...(revocations && {revocations}),
  expected: {withoutAValidationTime, atTheValidationTime}});
const covers = (id, record) => item(id, DAY, over(record), true, COUNTS);
const coversNothing = (id, record) => item(id, DAY, over(record), false, CONTENT);
const fact = (revokedAt, reason) => [{certificate: 'signer', revokedAt, reason}];

const cases = [
  covers('stored-record', 'operation'),
  covers('members-in-another-order-with-whitespace', 'reordered'),
  coversNothing('another-key', 'anotherKey'),
  coversNothing('one-bit-of-the-key', 'oneBitOfTheKey'),
  coversNothing('another-algorithm-in-the-key', 'anotherKeyAlgorithm'),
  coversNothing('another-content', 'anotherContent'),
  coversNothing('content-one-octet-longer', 'longerContent'),
  coversNothing('content-one-octet-shorter', 'shorterContent'),
  coversNothing('another-key-and-content', 'anotherKeyAndContent'),
  coversNothing('another-signature', 'anotherSignature'),
  coversNothing('without-the-key', 'withoutTheKey'),
  coversNothing('without-the-content', 'withoutTheContent'),
  coversNothing('without-the-signature', 'withoutTheSignature'),
  coversNothing('signature-alone', 'signatureAlone'),
  coversNothing('signature-repeated', 'signatureRepeated'),
  covers('another-algorithm-name', 'anotherAlgorithmName'),
  covers('another-credential-and-key-handle', 'anotherCredential'),
  covers('another-policy-and-attestation', 'anotherPolicy'),
  item('no-evidence', DAY, undefined, false, 'no-coverage'),
  item('no-evidence-before-the-deadline', '2026-12-01T12:00:00Z', undefined, false, 'no-coverage'),
  item('at-the-gen-time', '2026-12-01T00:00:00Z', STORED, true, COUNTS),
  item('one-second-before-the-gen-time', '2026-11-30T23:59:59Z', STORED, true, 'before-the-last-token'),
  item('at-the-end-of-the-certificates', '2027-12-01T00:00:00Z', STORED, true, COUNTS),
  item('one-second-after-the-certificates', '2027-12-01T00:00:01Z', STORED, true, 'certificates-ended'),
  item('renewed', ENDED, renewedBy('renewed'), true, COUNTS),
  item('renewed-too-late', ENDED, renewedBy('renewedTooLate'), true, 'renewed-too-late'),
  item('one-microsecond-before-the-deadline', DAY, over('operation', 'beforeTheDeadline'), true, COUNTS),
  item('at-the-deadline', DAY, over('operation', 'atTheDeadline'), false, 'after-the-deadline'),
  item('at-the-start-of-the-certificates', DAY, over('operation', 'atTheStart'), true, COUNTS),
  item('one-microsecond-before-the-certificates', DAY, over('operation', 'beforeTheStart'), false,
    'outside-its-certificates'),
  item('root-not-trusted', DAY, {...STORED, trusted: []}, true, 'root-not-trusted'),
  item('superseded-after-the-token', LATER, STORED, true, COUNTS, fact(JANUARY, 4)),
  item('superseded-before-the-token', LATER, STORED, true, 'token-after-revocation', fact('2026-11-30T00:00:00Z', 4)),
  item('compromised-after-the-token', LATER, STORED, true, NOT_RENEWED, fact(JANUARY, 1)),
  item('validation-before-the-compromise', DAY, STORED, true, COUNTS, fact(JANUARY, 1)),
  item('validation-at-the-compromise', JANUARY, STORED, true, NOT_RENEWED, fact(JANUARY, 1)),
  item('renewed-before-the-compromise', NOVEMBER, renewedBy('renewed'), true, COUNTS, fact('2027-11-10T00:00:00Z', 1)),
  item('renewed-after-the-compromise', NOVEMBER, renewedBy('renewed'), true, NOT_RENEWED, fact('2027-06-15T00:00:00Z', 1)),
  item('fact-of-a-wrong-form', DAY, STORED, true, 'revocation-form', [{}]),
  // Two rules fail in the caller with a validation time.
  item('no-evidence-and-form', DAY, undefined, false, 'no-coverage', [{}]),
  item('another-key-after-the-certificates', ENDED, over('anotherKey'), false, CONTENT),
  item('another-content-and-form', DAY, over('anotherContent'), false, CONTENT, [{}]),
  item('another-key-under-an-untrusted-root', DAY, {...over('anotherKey'), trusted: []}, false, CONTENT),
];

const text = value => value.toString('base64');
const vector = {
  scope: 'Whether an ML-DSA-87 timestamp token over an operation record covers the listed Ed25519 signature, its public key and the signed content, and whether that signature counts at a validation time. A test signer issued the tokens and chose every genTime; no TSA took part, and no certificate was revoked. No Ed25519 or RSA signature was made for this vector. The rules belong to this component.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  operationDeadline: JSON.parse(read('timestamp-coverage.json')).classicalDeadline,
  rules: {
    'no-coverage': 'The caller has no evidence for the signature.',
    [CONTENT]: 'The covered bytes do not hold the listed signature, its public key and the signed content.',
  },
  certificatesDerBase64: {signer: text(signer.certificate)},
  rootsDerBase64: {first: text(first.certificate), second: text(second.certificate)},
  recordsBase64: Object.fromEntries(Object.entries(records).map(([name, value]) => [name, text(value)])),
  tokens,
  cases,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/operation-record-content.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
