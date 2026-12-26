// Builds vectors/timestamp-key-usage-encoding.json: the key usage of the two certificates of a
// timestamp token as a list of named bits in DER, whose last bit is 1. The ML-DSA-87 tokens and
// certificates are signed with keys that exist only in memory, so a rebuild yields new, equally
// valid ones. The changed roots need no signature, because the caller of a reader configures the
// root, and the RSA cases are changed copies of the stored response and its root. An optional
// argument names another output file.
import {createHash, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {elements} from '../reference/fixed-timestamp-token.mjs';
import {TRUE, der, hex, octets, oid, parts, replaceContent, seq, signerChanges} from './changed-certificates.mjs';
import {issue, newRoot, newSigner, utcTime} from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const operation = read('operation-evidence.json');
const stored = JSON.parse(read('rsa-timestamp-response.json'));
const base64 = value => value.toString('base64'), bytes = value => Buffer.from(value, 'base64');

const extension = (type, value, critical = TRUE) => seq(oid(type), critical, octets(value));
const PURPOSE = extension('551d25', seq(oid('2b06010505070308'))), BASIC = extension('551d13', seq());
const usage = (value, critical) => extension('551d0f', hex(value), critical);
const R = 'read', K = 'key-usage', ROOT = 'root-form', SIGNER = 'signer-form';
const PASSED = 'certificate-chain', REFUSED = 'certificate-purpose';

// Only the bit after the unused ones decides. In a value of three octets decipherOnly is in the
// second one, so a reader that looks for it in the last octet reads the wrong bit.
const signerValues = [
  ['digital-signature', '03020780', R],
  ['digital-signature-with-one-zero-bit', '03020680', K],
  ['digital-signature-with-seven-zero-bits', '03020080', K],
  ['non-repudiation', '03020640', R],
  ['non-repudiation-with-one-zero-bit', '03020540', K],
  ['digital-signature-and-crl-signing', '03020182', R],
  ['digital-signature-and-crl-signing-with-one-zero-bit', '03020082', K],
  ['digital-signature-and-bit-9', '0303068040', R],
  ['digital-signature-and-bit-9-with-one-zero-bit', '0303058040', K],
  ['digital-signature-and-bit-15', '0303008001', R],
  ['digital-signature-with-seven-unused-bits-and-one-zero-bit', '0303078000', K],
  ['digital-signature-with-an-octet-of-zero-bits', '0303008000', K],
  ['digital-signature-and-bit-16', '030407800080', R],
  ['digital-signature-and-bit-17', '030406800040', R],
  ['digital-signature-decipher-only-and-bit-17', '030406808040', K],
  ['digital-signature-with-two-octets-of-zero-bits', '030400800000', K],
  ['digital-signature-and-bit-9-with-an-octet-of-zero-bits', '030400804000', K],
];
const forms = signerValues.map(([id, value, expected]) =>
  ({id, afterPublicKeyHex: der(0xa3, seq(BASIC, PURPOSE, usage(value))).toString('hex'), expected}));
forms.push({id: 'zero-bits-in-a-key-usage-that-is-not-critical', expected: K,
  afterPublicKeyHex: der(0xa3, seq(BASIC, PURPOSE, usage('03020080', hex('')))).toString('hex')});

const validity = [utcTime('261101000000Z'), utcTime('351201000000Z')];
const authority = newRoot({validity}), plain = newSigner({issuer: authority, serial: '7400', validity});
// The same key and name in a certificate with another key usage, signed by the root
function withUsage(value) {
  const [tbs, algorithm] = elements(elements(plain.certificate)[0].content);
  const signed = seq(...parts(tbs.content).slice(0, -1), der(0xa3, seq(BASIC, PURPOSE, usage(value))));
  return {...plain, certificate: seq(signed, algorithm.raw,
    der(3, hex('00'), sign(null, signed, authority.key.privateKey)))};
}
const signers = {
  'digital-signature': [plain, R],
  'digital-signature-with-seven-zero-bits': [withUsage('03020080'), SIGNER],
  'digital-signature-with-two-octets-of-zero-bits': [withUsage('030400800000'), SIGNER],
  'digital-signature-and-bit-16': [withUsage('030407800080'), R],
  'digital-signature-decipher-only-and-bit-17': [withUsage('030406808040'), K],
};
const tokens = {}, certificatesDerBase64 = {};
const cases = Object.entries(signers).map(([id, [signer, expected]]) => {
  const {genTime, tokenDerSha256, tokenDerBase64} =
    issue(operation, '20261130000000Z', '0c01', undefined, {signer});
  tokens[id] = {genTime, accuracySeconds: 1, tokenDerSha256, tokenDerBase64};
  certificatesDerBase64[id] = base64(signer.certificate);
  return {id: 'signer-with-' + id, token: id, expected};
});

// The fact names a certificate of the same key that the readers refuse in a token.
const chain = (id, expected, certificate) => ({id, validationTime: '2028-01-01T00:00:00Z',
  evidence: {record: 'operation', root: 'root', trusted: ['root'], chain: [{token: 'digital-signature'}]},
  ...(certificate && {revocations: [{certificate, revokedAt: '2027-06-01T00:00:00Z'}]}), expected});
const REVOKED = 'not-renewed-before-revocation';
const chains = [
  chain('no-revocation', 'counts'),
  chain('revoked-certificate-of-the-token', REVOKED, 'digital-signature'),
  chain('revoked-certificate-with-seven-zero-bits', REVOKED, 'digital-signature-with-seven-zero-bits'),
  chain('revoked-certificate-with-two-octets-of-zero-bits', REVOKED,
    'digital-signature-with-two-octets-of-zero-bits'),
];

// The place of the key usage in a certificate: signed fields, extensions, list
function usagePath(certificate) {
  const fields = elements(elements(elements(certificate)[0].content)[0].content);
  const list = elements(elements(fields.at(-1).content)[0].content);
  const at = list.findIndex(({content}) => elements(content)[0].raw.equals(oid('551d0f')));
  return [0, fields.length - 1, 0, at, elements(list[at].content).length - 1];
}
const rootCases = (certificate, prefix, refused, values) => values.map(([id, value, good]) =>
  ({id: prefix + id, changes: replaceContent(certificate, usagePath(certificate), hex(value)),
    expected: good ? R : refused}));
const roots = rootCases(authority.certificate, 'root-', ROOT, [
  ['certificate-signing', '03020204', true],
  ['certificate-signing-with-one-zero-bit', '03020104', false],
  ['certificate-signing-with-two-zero-bits', '03020004', false],
  ['certificate-signing-and-decipher-only', '0303070480', true],
  ['certificate-signing-with-an-octet-of-zero-bits', '0303000400', false],
  ['certificate-signing-and-bit-16', '030407040080', true],
  ['certificate-signing-with-two-octets-of-zero-bits', '030400040000', false],
]);
const rsaRoots = rootCases(bytes(stored.rootsDerBase64.root), 'rsa-root-', PASSED, [
  ['certificate-and-crl-signing', '03020106', true],
  ['certificate-and-crl-signing-with-one-zero-bit', '03020006', false],
  ['certificate-signing', '03020204', true],
  ['certificate-signing-with-an-octet-of-zero-bits', '0303000400', false],
  ['certificate-signing-and-bit-16', '030407040080', true],
  ['certificate-signing-with-two-octets-of-zero-bits', '030400040000', false],
]);

// The change of the certificate breaks its signature, so certificate-chain shows that the
// response has passed the rule on the purpose.
const item = stored.cases.find(({id}) => id === 'stored-response'), response = bytes(item.responseDerBase64);
const rsaSigner = bytes(stored.rootsDerBase64.signer);
const signed = elements(elements(elements(rsaSigner)[0].content)[0].content);
const [, , ...others] = parts(elements(elements(signed.at(-1).content)[0].raw)[0].content);
const rsa = signerValues.filter(([, value]) => value !== '03020780').map(([id, value, expected]) =>
  ({id: 'rsa-' + id, changes: signerChanges(response, rsaSigner, [BASIC, usage(value), ...others]),
    expected: expected === R || value === '030406808040' ? PASSED : REFUSED}));

const vector = {
  scope: 'The encoding of the key usage in the two certificates of a timestamp token. The ML-DSA-87 tokens have valid signatures. A case in roots or rsaRoots is a changed copy of the root of the token of the case signer-with-digital-signature or of the stored RSA response, and one in rsa a changed copy of the response of the case stored-response in rsa-timestamp-response.json. A test signer issued the ML-DSA-87 tokens and chose every time; no TSA took part, and no certificate was revoked.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  operationDeadline: JSON.parse(read('timestamp-token-chain.json')).classicalDeadline,
  rules: {
    'key-usage': 'X.690, section 11.2.2: the DER encoding of a list of named bits has no 0 bits at its end. This rule of the certificate purpose and key usage vectors includes that.',
    'signer-form': 'The rule of the certificate form vector for the certificate of the signer, which comes before key-usage and includes the encoding of the key usage.',
    'root-form': 'The same rule for the root.',
    'certificate-purpose': 'The rule of the RSA response vector for the purpose, which includes the encoding of the key usage and not the five bits of RFC 9881.',
    'certificate-chain': 'The rule of the RSA response vector after certificate-purpose, which includes the form of the root.',
  },
  // The results that earlier vectors state by the earlier rules. Their bytes do not change.
  superseded: [
    ['timestamp-certificate-purpose.json', 'forms', 'digital-signature-with-zero-bits', K],
    ['timestamp-certificate-key-usage.json', 'forms', 'second-byte-of-zero-bits', K],
    ['timestamp-certificate-form.json', 'roots', 'usage-certificate-signing-with-zero-bits', ROOT],
    ['rsa-timestamp-root-form.json', 'roots', 'usage-certificate-signing-with-zero-bits', PASSED],
  ].map(([vector, group, id, expected]) => ({vector, group, id, stated: R, expected})),
  rsaResponseSha256: createHash('sha256').update(response).digest('hex'),
  rootsDerBase64: {root: base64(authority.certificate)},
  certificatesDerBase64,
  recordsBase64: {},
  tokens,
  forms,
  cases,
  chains,
  roots,
  rsaRoots,
  rsa,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/timestamp-key-usage-encoding.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
