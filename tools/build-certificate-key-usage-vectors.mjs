// Builds vectors/timestamp-certificate-key-usage.json: the key usage bits that an ML-DSA-87
// certificate must not have, and the bit for certificate signing without the CA flag, in the
// certificate that signs a timestamp token. The ML-DSA-87 tokens and certificates are signed with
// keys that exist only in memory, so a rebuild yields new, equally valid ones. The RSA cases are
// changed copies of the stored response and need no signature. An optional argument names another
// output file.
import {createHash, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {elements} from '../reference/fixed-timestamp-token.mjs';
import {TRUE, der, hex, octets, oid, parts, seq, signerChanges} from './changed-certificates.mjs';
import {issue, newRoot, newSigner, utcTime} from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const operation = read('operation-evidence.json');
const stored = JSON.parse(read('rsa-timestamp-response.json'));
const base64 = value => value.toString('base64'), bytes = value => Buffer.from(value, 'base64');

// The nine bits of RFC 5280 section 4.2.1.3 in their order
const NAMES = ['digital-signature', 'non-repudiation', 'key-encipherment', 'data-encipherment',
  'key-agreement', 'certificate-signing', 'crl-signing', 'encipher-only', 'decipher-only'];
const FORBIDDEN = [2, 3, 4, 7, 8], SIGN = 5, CRL = 6;
function bits(places, size = 0) {
  const value = Buffer.alloc(Math.max((Math.max(...places) >> 3) + 1, size));
  for (const place of places) value[place >> 3] |= 0x80 >> (place & 7);
  let unused = 0;
  while (unused < 7 && !(value.at(-1) >> unused & 1)) unused++;
  return der(0x03, Buffer.from([unused]), value);
}
const NO_FLAG = hex(''), PATH = hex('020100'), CA = TRUE;
const extension = (type, value, critical = TRUE) => seq(oid(type), critical, octets(value));
const PURPOSE = extension('551d25', seq(oid('2b06010505070308')));
const basic = (content = NO_FLAG, critical) => extension('551d13', seq(content), critical);
const usage = (places, size, critical) => extension('551d0f', bits(places, size), critical);
const NOT_CRITICAL = hex('');

const forms = [];
const form = (id, expected, ...list) =>
  forms.push({id, afterPublicKeyHex: der(0xa3, seq(...list)).toString('hex'), expected});
const common = (id, expected, places, {flag, size, critical} = {}) =>
  form(id, expected, basic(flag), PURPOSE, usage(places, size, critical));
const R = 'read', K = 'key-usage';
for (const first of [0, 1]) for (const place of FORBIDDEN)
  common(`${NAMES[first]}-and-${NAMES[place]}`, K, [first, place]);
common('all-five-with-digital-signature', K, [0, ...FORBIDDEN]);
common('every-bit-of-a-ca', K, [...NAMES.keys()], {flag: CA});
common('key-encipherment-in-a-key-usage-that-is-not-critical', K, [0, 2], {critical: NOT_CRITICAL});
common('key-encipherment-with-a-second-byte-of-zero-bits', K, [0, 2], {size: 2});
common('digital-signature-alone', R, [0]);
common('non-repudiation-alone', R, [1]);
common('second-byte-of-zero-bits', R, [0], {size: 2});
common('digital-signature-and-the-bit-after-decipher-only', R, [0, 9]);
common('digital-signature-and-crl-signing', R, [0, CRL]);
form('no-key-usage-of-a-ca', R, basic(CA), PURPOSE);
common('certificate-signing-of-a-ca', R, [0, SIGN], {flag: CA});
common('certificate-signing-of-a-ca-with-a-path-length', R, [0, SIGN], {flag: Buffer.concat([CA, PATH])});
common('four-allowed-bits-of-a-ca', R, [0, 1, SIGN, CRL], {flag: CA});
form('certificate-signing-of-a-ca-by-an-extension-that-is-not-critical', R,
  basic(CA, NOT_CRITICAL), PURPOSE, usage([0, SIGN]));
form('certificate-signing-before-the-basic-constraints-of-a-ca', R, usage([0, SIGN]), PURPOSE, basic(CA));
common('certificate-signing-without-the-ca-flag', K, [0, SIGN]);
common('non-repudiation-and-certificate-signing-without-the-ca-flag', K, [1, SIGN]);
common('certificate-and-crl-signing-without-the-ca-flag', K, [0, SIGN, CRL]);
common('certificate-signing-with-the-ca-flag-false', K, [0, SIGN], {flag: hex('010100')});
common('certificate-signing-with-a-path-length-only', K, [0, SIGN], {flag: PATH});
form('certificate-signing-without-basic-constraints', K, PURPOSE, usage([0, SIGN]));
form('certificate-signing-before-basic-constraints-without-the-ca-flag', K,
  usage([0, SIGN]), PURPOSE, basic());
form('certificate-signing-with-basic-constraints-twice', K,
  basic(CA), basic(), PURPOSE, usage([0, SIGN]));
common('certificate-signing-of-a-ca-and-key-encipherment', K, [0, 2, SIGN], {flag: CA});

const validity = [utcTime('261101000000Z'), utcTime('351201000000Z')];
const authority = newRoot({validity});
function withExtensions(certificate, list) {
  const [tbs, algorithm] = elements(elements(certificate)[0].content);
  const signed = seq(...parts(tbs.content).slice(0, -1), der(0xa3, seq(...list)));
  return seq(signed, algorithm.raw, der(3, hex('00'), sign(null, signed, authority.key.privateKey)));
}
let serial = 0x7100;
function signerWith(places, flag) {
  const signer = newSigner({issuer: authority, serial: (serial++).toString(16), validity});
  return {...signer, certificate: withExtensions(signer.certificate, [basic(flag), PURPOSE, usage(places)])};
}
const ALONE = 'digital-signature', KEYS = 'key-encipherment';
const signers = {
  [ALONE]: signerWith([0]), [KEYS]: signerWith([0, 2]), 'decipher-only': signerWith([0, 8]),
  'certificate-signing-without-the-ca-flag': signerWith([0, SIGN]),
  'certificate-signing-of-a-ca': signerWith([0, SIGN], CA),
};
const tokens = {}, recordsBase64 = {};
function keep(name, covered, genTime, signer, number) {
  const {tokenDerSha256, tokenDerBase64} = issue(covered, genTime, number, undefined, {signer: signers[signer]});
  tokens[name] = {genTime, accuracySeconds: 1, tokenDerSha256, tokenDerBase64};
}
const roots = {root: authority.certificate,
  'root-with-every-bit': withExtensions(authority.certificate, [basic(CA), usage([...NAMES.keys()])])};
const cases = Object.keys(signers).map(id => {
  keep(id, operation, '20261130000000Z', id, '0a01');
  return {id: 'signer-with-' + id, token: id, root: 'root',
    expected: [ALONE, 'certificate-signing-of-a-ca'].includes(id) ? R : K};
});
cases.push({id: 'root-with-every-bit', token: ALONE, root: 'root-with-every-bit', expected: R});

function renewal(id, first, signer, expected) {
  recordsBase64[id] = base64(Buffer.from(JSON.stringify({format: 'synthetic-token-renewal-record-v1',
    tokenDerBase64: tokens[first].tokenDerBase64, rootCertificateDerBase64: base64(authority.certificate)}), 'utf8'));
  keep(id, bytes(recordsBase64[id]), '20270301000000Z', signer, '0a02');
  return {id, validationTime: '2028-01-01T00:00:00Z', evidence: {record: 'operation', root: 'root',
    trusted: ['root'], chain: [{token: first}, {token: id, record: id}]}, expected};
}
const chains = [
  renewal('renewal-by-a-signer-with-digital-signature', ALONE, ALONE, 'counts'),
  renewal('renewal-by-a-signer-with-key-encipherment', ALONE, KEYS, 'token-not-verified'),
  renewal('first-token-by-a-signer-with-key-encipherment', KEYS, ALONE, 'token-not-verified'),
];

// The change of the certificate breaks its signature, so certificate-chain shows that the
// response has passed the rule on the purpose.
const item = stored.cases.find(({id}) => id === 'stored-response'), response = bytes(item.responseDerBase64);
const rsaSigner = bytes(stored.rootsDerBase64.signer);
const signed = elements(elements(elements(rsaSigner)[0].content)[0].content);
const [, , ...others] = parts(elements(elements(signed.at(-1).content)[0].raw)[0].content);
const rsa = [];
const changedResponse = (id, expected, ...list) => rsa.push({id: 'rsa-' + id,
  changes: signerChanges(response, rsaSigner, [...list, ...others]), expected});
const PASSED = 'certificate-chain', REFUSED = 'certificate-purpose';
for (const place of FORBIDDEN)
  changedResponse(`${ALONE}-and-${NAMES[place]}`, PASSED, basic(), usage([0, place]));
changedResponse('certificate-signing-without-the-ca-flag', REFUSED, basic(), usage([0, SIGN]));
changedResponse('non-repudiation-and-certificate-signing-without-the-ca-flag', REFUSED, basic(), usage([1, SIGN]));
changedResponse('certificate-and-crl-signing-without-the-ca-flag', REFUSED, basic(), usage([0, SIGN, CRL]));
changedResponse('certificate-signing-with-the-ca-flag-false', REFUSED, basic(hex('010100')), usage([0, SIGN]));
changedResponse('certificate-signing-with-a-path-length-only', REFUSED, basic(PATH), usage([0, SIGN]));
changedResponse('certificate-signing-without-basic-constraints', REFUSED, usage([0, SIGN]));
changedResponse('certificate-signing-with-basic-constraints-twice', REFUSED, basic(CA), basic(), usage([0, SIGN]));
changedResponse('certificate-signing-of-a-ca', PASSED, basic(CA), usage([0, SIGN]));
changedResponse('certificate-signing-of-a-ca-by-an-extension-that-is-not-critical', PASSED,
  basic(CA, NOT_CRITICAL), usage([0, SIGN]));
changedResponse('certificate-signing-of-a-ca-and-key-encipherment', PASSED, basic(CA), usage([0, 2, SIGN]));
changedResponse('crl-signing-without-the-ca-flag', PASSED, basic(), usage([0, CRL]));

const vector = {
  scope: 'The key usage of the certificate that signs a timestamp token. The ML-DSA-87 tokens have valid signatures. The RSA cases are changed copies of the response of the case stored-response in rsa-timestamp-response.json. A test signer issued the ML-DSA-87 tokens and chose every time; no TSA took part.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  operationDeadline: JSON.parse(read('timestamp-token-chain.json')).classicalDeadline,
  rules: {
    'key-usage': 'RFC 9881, section 5: the key usage of an ML-DSA certificate has none of the bits keyEncipherment, dataEncipherment, keyAgreement, encipherOnly and decipherOnly. RFC 5280, sections 4.2.1.3 and 4.2.1.9: keyCertSign is set only if the basic constraints have the CA flag.',
    'certificate-purpose': 'The rule of the RSA response vector for the purpose, which includes the CA flag that goes with keyCertSign and not the five bits of RFC 9881.',
    'certificate-chain': 'The rule of the RSA response vector after certificate-purpose.',
  },
  // The results that an earlier vector states by the earlier rule. Its bytes do not change.
  superseded: ['digital-signature-and-certificate-signing', 'digital-signature-and-decipher-only'].map(id =>
    ({vector: 'timestamp-certificate-purpose.json', group: 'forms', id, stated: R, expected: K})),
  rsaResponseSha256: createHash('sha256').update(response).digest('hex'),
  rootsDerBase64: Object.fromEntries(Object.entries(roots).map(([id, value]) => [id, base64(value)])),
  recordsBase64,
  tokens,
  forms,
  cases,
  chains,
  rsa,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/timestamp-certificate-key-usage.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
