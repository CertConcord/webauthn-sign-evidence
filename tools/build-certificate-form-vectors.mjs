// Builds vectors/timestamp-certificate-form.json: the form of the two certificates of an
// ML-DSA-87 timestamp token. The root cases are changed copies of the root in
// timestamp-token-form.json, which the caller configures, so they need no signature. The tokens
// are signed with keys that exist only in memory, so a rebuild yields new, equally valid ones.
// An optional argument names another output file.
import {sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {elements} from '../reference/fixed-timestamp-token.mjs';
import {TRUE, changedCertificates, der, hex, octets, oid, parts, seq, text} from './changed-certificates.mjs';
import {digest, issue, newRoot, newSigner, signedAttribute} from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const operation = read('operation-evidence.json');
const root = Buffer.from(JSON.parse(read('timestamp-token-form.json')).trustAnchorDerBase64, 'base64');
const OTHER = hex('300b0609608648016503040312');
const changed = changedCertificates(root, {
  label: 'CertConcord synthetic ML-DSA-87 test root', otherAlgorithm: OTHER,
  outerAlgorithms: {'another-outer-algorithm': OTHER,
    'outer-algorithm-with-null': hex('300d06096086480165030403130500')},
  innerAlgorithms: {'another-inner-algorithm': OTHER},
  serialNumber: {id: 'two-byte-serial-number', value: hex('02021001')},
});
const {constraints, outer, unknown} = changed;
unknown('subject-key-identifier', 'form', oid('551d0e'), octets(octets(hex('01'))));
unknown('authority-key-identifier', 'form', oid('551d23'), octets(seq(hex('800101'))));
const chain = ['same-name', 'root-signature', 'ca-certificate', 'certificate-signing'];
const roots = changed.roots.map(item => ({...item, expected: item.expected === 'read' ? 'read' :
  chain.includes(item.expected) ? 'certificate-chain' : 'root-form'}));

// The two times that a reader takes from the root, on both sides of the years 49 and 50.
const periods = {
  'validity-from-1950': ['1950-01-01T00:00:00Z', '2027-12-01T00:00:00Z'],
  'validity-until-2049': ['2026-11-30T00:00:00Z', '2049-12-31T23:59:59Z'],
  'validity-until-2050': ['2026-11-30T00:00:00Z', '2050-01-01T00:00:00Z'],
  'validity-until-9999': ['2026-11-30T00:00:00Z', '9999-12-31T23:59:59Z'],
};
for (const item of roots) if (item.id in periods) item.validity = periods[item.id];
// The stored vector has the result of the earlier rule, and the list superseded in
// timestamp-certificate-critical-extension.json gives the present one.
roots.find(({id}) => id === 'extension-unknown-and-critical').expected = 'read';
const U = '551d0f', from = text(0x17, '261130000000Z');

// Certificates that the key of a new root has signed with these bytes, for one signer key.
const authority = newRoot();
let number = 0x5100;
function signerWith({change = list => list, algorithm: outside, unusedBits = 0} = {}) {
  const signer = newSigner({issuer: authority, serial: (number++).toString(16)});
  const [tbs, inside] = elements(elements(signer.certificate)[0].content);
  const content = seq(...change(parts(tbs.content)));
  return {...signer, certificate: seq(content, outside ?? inside.raw,
    der(0x03, Buffer.from([unusedBits]), sign(null, content, authority.key.privateKey)))};
}
const put = (at, value) => ({change: list => [...list.slice(0, at), value(list[at]), ...list.slice(at + 1)]});
const lowerCase = value => Buffer.from(value).fill('certconcord', value.indexOf('CertConcord'), value.indexOf('CertConcord') + 11);
const withExtension = extension => value =>
  der(0xa3, seq(...parts(elements(elements(value)[0].content)[0].content), extension));
const tokens = {};
function keep(id, {signer = signerWith(), genTime = '20261201000000Z', ...form} = {}) {
  const {tokenDerSha256, tokenDerBase64} = issue(operation, genTime, '0801', undefined, {signer, ...form});
  tokens[id] = {genTime, accuracySeconds: 1, tokenDerSha256, tokenDerBase64};
}
// An attribute type that no reader knows, 2.999.4.
const unknownAttribute = value => ({attributes: list => [...list, signedAttribute('883704', hex(value))]});
keep('issued');
keep('signer-with-another-outer-algorithm', {signer: signerWith({algorithm: OTHER})});
keep('signer-with-an-unused-signature-bit', {signer: signerWith({unusedBits: 1})});
keep('signer-with-subject-key-identifier', {signer: signerWith(
  put(7, withExtension(seq(oid('551d0e'), octets(octets(hex('01')))))))});
keep('signer-until-2049-in-generalized-time', {signer: signerWith(
  put(4, () => seq(from, text(0x18, '20491231235959Z'))))});
keep('signer-issuer-in-another-case', {signer: signerWith(put(3, lowerCase))});
keep('attribute-value-not-der', unknownAttribute('04'));
keep('attribute-without-a-value', unknownAttribute(''));
keep('message-digest-with-two-values', {attributes: list => list.map((value, index) => {
  if (index !== 1) return value;
  const [type, set] = elements(elements(value)[0].content);
  return seq(type.raw, der(0x31, set.content, set.content));
})});
keep('year-0000', {genTime: '00000101000000Z'});
const rootWith = value => {
  const list = parts(elements(elements(authority.certificate)[0].content)[0].content);
  const content = seq(...list.slice(0, 7), der(0xa3, seq(constraints, seq(oid(U), TRUE, octets(hex(value))))));
  return seq(content, outer, der(0x03, Buffer.from([0]), sign(null, content, authority.key.privateKey)));
};
const expected = {'signer-issuer-in-another-case': 'certificate-chain',
  'message-digest-with-two-values': 'message-digest', 'year-0000': 'gen-time'};
const list = Object.keys(tokens).map(id => ({id, token: id, root: 'root', expected: expected[id] ??
  (id.startsWith('signer-') ? 'signer-form' : 'read')}));
list.push({id: 'root-with-crl-signing-only', token: 'issued', root: 'crl-signing-only',
  expected: 'certificate-chain'});

const base64 = value => value.toString('base64');
const vector = {
  scope: 'The form of the two certificates of an ML-DSA-87 RFC 3161 token. The roots are changed copies of trustAnchorDerBase64 in timestamp-token-form.json, and a case reads its first token in read under the changed root. The tokens have valid signatures. A test signer issued them and chose every time; no TSA took part.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  rules: {
    'root-form': 'The root certificate has the form of the draft.',
    'signer-form': 'The certificate in the token has the form of the draft.',
    'certificate-chain': 'The root is a CA certificate that may sign certificates and has issued the certificate in the token.',
    'message-digest': 'The message-digest attribute has one value, the SHA-512 value of the signed content.',
    'gen-time': 'genTime is a real date and time.',
  },
  rootSha256: digest('sha256', root),
  roots,
  rootsDerBase64: {root: base64(authority.certificate), 'crl-signing-only': base64(rootWith('03020102'))},
  tokens,
  cases: list,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/timestamp-certificate-form.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
