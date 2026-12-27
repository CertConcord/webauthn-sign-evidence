// Builds vectors/timestamp-token-values.json: the encoding of the policy, the serial number, the nonce
// and ordering in the TSTInfo of a timestamp token, and the name in tsa. The ML-DSA-87 tokens are
// signed with keys that exist only in memory, so a rebuild yields new, equally valid ones. The
// TSTInfo of the RSA token is under its signature, so the cases of its fields hold a TSTInfo alone.
// No RSA signature is made. An optional argument names another output file.
import {createHash} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {certificateForm, elements} from '../reference/fixed-timestamp-token.mjs';
import {TRUE, apply, der, hex, octets, oid, parts, replaceContent, seq, text, walk} from './changed-certificates.mjs';
import {issue, newRoot, newSigner, utcTime} from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const operation = read('operation-evidence.json');
const stored = JSON.parse(read('rsa-timestamp-response.json'));
const base64 = value => value.toString('base64'), bytes = value => Buffer.from(value, 'base64');

const R = 'read', T = 'token-form';
// The content of the policy. The numbers 88 37 are 2.999, the arc reserved for examples.
const POLICIES = [
  ['with-80-before-the-first-number', '80883701', T],
  ['with-80-before-a-later-number', '88378001', T],
  ['that-ends-inside-a-number', '883781', T],
  ['that-ends-with-80', '88378180', T],
  ['of-only-80', '80', T],
  ['without-content', '', T],
  ['with-80-inside-a-number', '8837818001', R],
  ['that-ends-with-7f', '88377f', R],
  ['of-one-number', '2a', R],
];
// The content of the serial number and of the nonce
const NUMBERS = [
  ['without-content', '', T],
  ['0-in-two-bytes', '0000', T],
  ['127-in-two-bytes', '007f', T],
  ['1-in-three-bytes', '000001', T],
  ['minus-1-in-two-bytes', 'ffff', T],
  ['minus-128-in-two-bytes', 'ff80', T],
  ['0', '00', R],
  ['128', '0080', R],
  ['minus-1', 'ff', R],
  ['minus-128', '80', R],
  ['minus-129', 'ff7f', R],
  ['of-20-bytes', '7f' + '01'.repeat(19), R],
  ['of-21-bytes', '7f' + '01'.repeat(20), R],
];
const integer = value => der(0x02, hex(value));
const policy = value => ({policy: oid(value)});
const serialNumber = value => ({serialNumber: integer(value)});
const nonce = value => ({nonce: integer(value)});
const VALUES = [
  ...POLICIES.map(([name, value, expected]) => ['policy-' + name, policy(value), expected]),
  ...NUMBERS.map(([name, value, expected]) => ['serial-number-' + name, serialNumber(value), expected]),
  ...NUMBERS.map(([name, value, expected]) => ['nonce-' + name, nonce(value), expected]),
];

// A TSTInfo with other fields. That of the stored RSA token has ordering and tsa and no nonce.
function withFields(raw, others) {
  const [version, policyField, imprint, serial, genTime, accuracy, ...rest] =
    parts(elements(raw)[0].content);
  const tagged = tag => rest.find(field => field[0] === tag) ?? Buffer.alloc(0);
  const now = {version, policy: policyField, imprint, serialNumber: serial, genTime, accuracy,
    ordering: tagged(0x01), nonce: tagged(0x02), tsa: tagged(0xa0), ...others};
  return seq(now.version, now.policy, now.imprint, now.serialNumber, now.genTime, now.accuracy,
    now.ordering, now.nonce, now.tsa);
}
// The imprint of other bytes, by a change of its last byte
const otherImprint = raw => {
  const imprint = Buffer.from(parts(elements(raw)[0].content)[2]);
  imprint[imprint.length - 1] ^= 1;
  return {imprint};
};
const wrongTime = {genTime: text(0x18, '20261130000000.0Z')};
const wrongAccuracy = {accuracy: seq(integer('0001'))};
const VERSION_2 = {version: integer('02')};
const BAD_POLICY = policy('80883701'), BAD_SERIAL = serialNumber('0001'), BAD_NONCE = nonce('0001');

const validity = [utcTime('261101000000Z'), utcTime('351201000000Z')];
const authority = newRoot({validity}), signer = newSigner({issuer: authority, serial: '7300', validity});
const tokens = {}, recordsBase64 = {};
// others gives the fields that replace those of the plain TSTInfo.
function keep(id, covered, genTime, number, others = () => ({}), form = {}) {
  const info = raw => withFields(raw, others(raw));
  const {tokenDerBase64} = issue(covered, genTime, number, undefined, {signer, info, ...form});
  tokens[id] = {tokenDerSha256: createHash('sha256').update(bytes(tokenDerBase64)).digest('hex'),
    tokenDerBase64};
  return bytes(tokenDerBase64);
}
const cases = [];
const signed = (id, expected, others, form) => {
  cases.push({id, token: id, expected});
  return keep(id, operation, '20261130000000Z', '0b01', others, form);
};
const RIGHT = 'right-fields';
signed(RIGHT, R);
for (const [id, field, expected] of VALUES) signed(id, expected, () => field);
// Tokens that break two rules show which rule comes first.
signed('policy-with-80-and-version-2', 'tst-info-version', () => ({...BAD_POLICY, ...VERSION_2}));
for (const [name, field] of [['policy-with-80', BAD_POLICY],
  ['serial-number-in-two-bytes', BAD_SERIAL], ['nonce-in-two-bytes', BAD_NONCE]])
  signed(name + '-and-another-imprint', T, raw => ({...field, ...otherImprint(raw)}));
signed('serial-number-in-two-bytes-and-a-wrong-time', T, () => ({...BAD_SERIAL, ...wrongTime}));
signed('nonce-in-two-bytes-and-a-wrong-accuracy', T, () => ({...BAD_NONCE, ...wrongAccuracy}));
signed('nonce-in-two-bytes-and-attributes-out-of-order', 'attribute-order', () => BAD_NONCE,
  {order: ([first, second, ...rest]) => [second, first, ...rest]});

// The signature is the last field of the token, so the change is in its last byte.
const LONG = 'nonce-in-two-bytes';
const long = keep(LONG, operation, '20261130000000Z', '0b01', () => BAD_NONCE);
const changed = [{id: LONG + '-and-a-damaged-signature', token: LONG, expected: 'signature',
  changes: [{at: long.length - 1, remove: 1, insertHex: Buffer.from([long.at(-1) ^ 1]).toString('hex')}]}];

const NOT = 'token-not-verified';
function chain(id, first, others, expected) {
  recordsBase64[id] = base64(Buffer.from(JSON.stringify({format: 'synthetic-token-renewal-record-v1',
    tokenDerBase64: tokens[first].tokenDerBase64, rootCertificateDerBase64: base64(authority.certificate)}), 'utf8'));
  keep(id, bytes(recordsBase64[id]), '20270301000000Z', '0b02', () => others);
  return {id, validationTime: '2028-01-01T00:00:00Z', evidence: {record: 'operation', root: 'root',
    trusted: ['root'], chain: [{token: first}, {token: id, record: id}]}, expected};
}
const chains = [
  chain('renewal-with-the-right-fields', RIGHT, {}, 'counts'),
  chain('renewal-with-a-negative-serial-number', RIGHT, serialNumber('ff'), 'counts'),
  chain('renewal-with-a-serial-number-in-two-bytes', RIGHT, BAD_SERIAL, NOT),
  chain('first-token-with-a-nonce-in-two-bytes', LONG, {}, NOT),
  chain('first-token-with-a-policy-with-80', 'policy-with-80-before-the-first-number', {}, NOT),
];

const item = stored.cases.find(({id}) => id === 'stored-response'), response = bytes(item.responseDerBase64);
const INFO = [1, 1, 0, 2, 1, 0], info = walk(response, INFO).node.content;
const certificate = bytes(stored.rootsDerBase64.signer);
const {issuer, subject} = certificateForm(certificate, {rsa: true});
const named = (...names) => ({tsa: der(0xa0, ...names)});
const directory = name => der(0xa4, name);
// The subject is one common name, in a set of one attribute.
const [type, value] = elements(elements(elements(elements(subject)[0].content)[0].content)[0].content);
const common = (tag, content) => der(0x31, seq(type.raw, der(tag, content)));
const otherText = Buffer.from(value.content);
otherText[otherText.length - 1] ^= 1;
const OTHER_NAME = named(directory(seq(common(value.tag, otherText))));
const ordering = content => ({ordering: der(0x01, hex(content))});
const alone = (id, others, expected) =>
  ({id: 'rsa-' + id, tstInfoHex: withFields(info, others).toString('hex'), expected});
const TSA = 'tsa-name';
const rsaTstInfos = [
  alone('stored', {}, R),
  ...VALUES.map(([id, field, expected]) => alone(id, field, expected)),
  ...[['false', '00'], ['01', '01'], ['fe', 'fe'], ['without-content', ''], ['in-two-bytes', 'ffff']]
    .map(([name, content]) => alone('ordering-' + name, ordering(content), T)),
  ...[
    ['another-name', OTHER_NAME],
    ['name-of-the-issuer', named(directory(issuer))],
    ['same-text-as-a-printable-string', named(directory(seq(common(0x13, value.content))))],
    ['one-more-item', named(directory(seq(common(value.tag, value.content), common(value.tag, value.content))))],
    ['empty-name', named(directory(seq()))],
    ['uri', named(text(0x86, 'https://tsa.example'))],
    ['dns-name', named(text(0x82, 'tsa.example'))],
    ['two-names', named(directory(subject), directory(subject))],
    ['element-after-the-name', named(der(0xa4, subject, hex('0500')))],
    ['without-content', named()],
    ['name-without-its-choice-tag', named(subject)],
  ].map(([name, others]) => alone('tsa-' + name, others, TSA)),
  alone('serial-number-in-two-bytes-and-another-imprint', {...BAD_SERIAL, ...otherImprint(info)}, T),
  alone('ordering-false-and-another-imprint', {...ordering('00'), ...otherImprint(info)}, T),
  alone('another-tsa-and-another-imprint', {...OTHER_NAME, ...otherImprint(info)}, 'imprint'),
  alone('another-tsa-and-a-wrong-time', {...OTHER_NAME, ...wrongTime}, T),
  alone('another-tsa-and-a-serial-number-in-two-bytes', {...OTHER_NAME, ...BAD_SERIAL}, T),
];
// The signed message digest covers the TSTInfo, so a changed copy of the response fails there.
const inResponse = (id, others) => ({id: 'rsa-response-' + id,
  changes: replaceContent(response, INFO, withFields(info, others)), expected: 'message-digest'});
const rsa = [
  {id: 'rsa-response-as-stored', changes: [], expected: 'counts'},
  inResponse('with-a-serial-number-in-two-bytes', BAD_SERIAL),
  inResponse('with-another-tsa', OTHER_NAME),
];
// The certificate of the RSA signer with one more extension. The form is read without a signature.
const EXTENSIONS = [0, 7, 0], alternative = octets(seq(text(0x82, 'tsa.example')));
const withName = (id, ...critical) => ({id: 'rsa-certificate-with-a-' + id, changes: replaceContent(certificate,
  EXTENSIONS, Buffer.concat([walk(certificate, EXTENSIONS).node.content, seq(oid('551d11'), ...critical, alternative)])),
expected: 'certificate-chain'});
const rsaCertificates = [
  {id: 'rsa-certificate-as-stored', changes: [], expected: R},
  withName('subject-alternative-name'),
  withName('critical-subject-alternative-name', TRUE),
];
for (const {changes} of rsaCertificates.slice(1)) elements(apply(certificate, changes));

const vector = {
  scope: 'The values of the fields in the TSTInfo of a timestamp token. The ML-DSA-87 tokens have valid signatures. A case in changed is a changed copy of the token that it names. A case in rsaTstInfos is the TSTInfo of the case stored-response in rsa-timestamp-response.json or a changed copy, without a signature. The cases in rsa are changed copies of that response, and those in rsaCertificates of the certificate of its signer. No RSA signature was made.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  operationDeadline: JSON.parse(read('timestamp-token-chain.json')).classicalDeadline,
  rules: {
    [T]: 'RFC 3161, section 2.4.2: the TSTInfo is DER encoded. ITU-T X.690, sections 8.3 and 8.19: an INTEGER has at least one byte and is in the fewest bytes, and so is each number of an OBJECT IDENTIFIER. Sections 11.1 and 11.5: TRUE is ff, and a value that is the default, here FALSE, is left out. For an RSA token it is the rule of the RSA response vector.',
    [TSA]: 'RFC 3161, section 2.4.2: tsa corresponds to a subject name of the certificate of the signer. By a rule of this component it is one directoryName with the same bytes as the subject.',
    'tst-info-version': 'The rule of the token version vector, which comes before token-form.',
    'attribute-order': 'The rule of the token version vector, which comes before token-form.',
    signature: 'The signature of the token, which comes before token-form.',
    imprint: 'The rule of the RSA response vector, which comes after token-form and before tsa-name.',
    'message-digest': 'The rule of the RSA response vector, which comes before the rules for the TSTInfo.',
    'certificate-chain': 'The rule of the RSA response vector, which includes the form of the certificate. The form allows no subjectAltName.',
    [NOT]: 'The rule of the token chain vector.',
  },
  rsaResponseSha256: createHash('sha256').update(response).digest('hex'),
  rootsDerBase64: {root: base64(authority.certificate)},
  recordsBase64,
  tokens,
  cases,
  changed,
  chains,
  rsaTstInfos,
  rsa,
  rsaCertificates,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/timestamp-token-values.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
