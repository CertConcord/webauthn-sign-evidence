// Builds vectors/timestamp-certificate-form.json: the form of the two certificates of an
// ML-DSA-87 timestamp token. The root cases are changed copies of the root in
// timestamp-token-form.json, which the caller configures, so they need no signature. The tokens
// are signed with keys that exist only in memory, so a rebuild yields new, equally valid ones.
// An optional argument names another output file.
import {sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {elements} from '../reference/fixed-timestamp-token.mjs';
import {digest, issue, newRoot, newSigner, signedAttribute} from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const operation = read('operation-evidence.json');
const root = Buffer.from(JSON.parse(read('timestamp-token-form.json')).trustAnchorDerBase64, 'base64');
const hex = value => Buffer.from(value, 'hex'), cat = (...list) => Buffer.concat(list);
function header(tag, length) {
  if (length < 0x80) return Buffer.from([tag, length]);
  const size = length.toString(16);
  const bytes = hex(size.length % 2 ? '0' + size : size);
  return cat(Buffer.from([tag, 0x80 | bytes.length]), bytes);
}
function der(tag, ...list) {
  const content = cat(...list);
  return cat(header(tag, content.length), content);
}
const seq = (...list) => der(0x30, ...list), oid = value => der(0x06, hex(value));
const octets = (...list) => der(0x04, ...list), text = (tag, value) => der(tag, Buffer.from(value, 'latin1'));
const parts = bytes => elements(bytes).map(node => node.raw);
const [signed, outer, signature] = parts(elements(root)[0].content);
// Version, serial number, algorithm, issuer, validity, subject, public key, extensions
const fields = parts(elements(signed)[0].content);
const [constraints, usage] = parts(elements(elements(fields[7])[0].content)[0].content);
const TRUE = hex('0101ff'), OTHER = hex('300b0609608648016503040312');
const roots = [];

// The changes that make the bytes from the stored root: the lengths at the start, and one place.
function changesOf(bytes) {
  const changes = [];
  let from = 0;
  if (bytes.length > 8 && bytes[1] === 0x82 && bytes[4] === root[4] && bytes[5] === 0x82 &&
      !bytes.subarray(0, 8).equals(root.subarray(0, 8))) {
    changes.push({at: 0, remove: 8, insertHex: bytes.subarray(0, 8).toString('hex')});
    from = 8;
  }
  const shorter = Math.min(root.length, bytes.length);
  while (from < shorter && root[from] === bytes[from]) from++;
  let same = 0;
  while (same < shorter - from && root.at(-1 - same) === bytes.at(-1 - same)) same++;
  const remove = root.length - same - from;
  const insertHex = bytes.subarray(from, bytes.length - same).toString('hex');
  if (remove > 0 || insertHex) changes.push({at: from, remove, insertHex});
  return changes;
}
const RULES = {read: 'read', form: 'root-form', chain: 'certificate-chain'};
const add = (id, expected, bytes) => roots.push({id, changes: changesOf(bytes), expected: RULES[expected]});
const whole = (id, expected, ...list) => add(id, expected, seq(...list));
const field = (id, expected, at, ...value) =>
  whole(id, expected, seq(...fields.slice(0, at), ...value, ...fields.slice(at + 1)), outer, signature);
const retag = (value, tag) => cat(Buffer.from([tag]), value.subarray(1));
const both = (id, tags, make) =>
  tags.forEach((tag, index) => make(`${id}-tag-${index ? 'smaller' : 'larger'}`, tag));
const extensions = (id, expected, ...list) => field(id, expected, 7, der(0xa3, seq(...list)));

add('stored', 'read', root);
add('empty', 'form', Buffer.alloc(0));
add('byte-after-the-certificate', 'form', cat(root, hex('00')));
add('element-after-the-certificate', 'form', cat(root, hex('0500')));
add('certificate-twice', 'form', cat(root, root));
add('last-byte-missing', 'form', root.subarray(0, -1));
both('certificate', [0x31, 0x2f], (id, tag) => add(id, 'form', retag(root, tag)));
whole('element-after-the-signature', 'form', signed, outer, signature, hex('0500'));
whole('no-signature', 'form', signed, outer);
both('signed-fields', [0x31, 0x2f], (id, tag) => whole(id, 'form', retag(signed, tag), outer, signature));
whole('another-outer-algorithm', 'form', signed, OTHER, signature);
whole('outer-algorithm-with-null', 'form', signed, hex('300d06096086480165030403130500'), signature);
both('signature', [0x04, 0x02], (id, tag) => whole(id, 'form', signed, outer, retag(signature, tag)));
const bits = elements(signature)[0].content;
whole('one-unused-signature-bit', 'form', signed, outer, der(3, hex('01'), bits.subarray(1)));
whole('signature-without-content', 'form', signed, outer, der(3));
// The caller has configured the root, so its own signature is not verified.
whole('another-root-signature', 'read', signed, outer, der(3, bits.subarray(0, -1), Buffer.from([bits.at(-1) ^ 1])));

field('no-version', 'form', 0);
field('version-2', 'form', 0, hex('a003020101'));
field('version-4', 'form', 0, hex('a003020103'));
both('version', [0xa1, 0x9f], (id, tag) => field(id, 'form', 0, retag(fields[0], tag)));
field('two-byte-serial-number', 'read', 1, hex('02021001'));
both('serial-number', [0x03, 0x01], (id, tag) => field(id, 'form', 1, retag(fields[1], tag)));
field('serial-number-not-minimal', 'form', 1, hex('02020001'));
field('serial-number-without-content', 'form', 1, hex('0200'));
field('another-inner-algorithm', 'form', 2, OTHER);
whole('another-algorithm-in-both-places', 'form', seq(...fields.slice(0, 2), OTHER, ...fields.slice(3)), OTHER, signature);

const CN = oid('550403'), named = (...attribute) => seq(der(0x31, seq(...attribute)));
const issuer = (id, expected, value) => field('issuer-' + id, expected, 3, value);
issuer('of-another-name', 'read', named(CN, text(0x0c, 'another issuer')));
issuer('in-a-printable-string', 'read', named(CN, text(0x13, "Az09 '()+,-./:=?")));
issuer('with-two-attributes-in-one-set', 'read', seq(der(0x31, seq(oid('550403'), text(0x0c, 'a')), seq(oid('55040a'), text(0x0c, 'b')))));
both('issuer', [0x31, 0x2f], (id, tag) => field(id, 'form', 3, retag(fields[3], tag)));
issuer('without-a-set', 'form', seq());
issuer('with-an-empty-set', 'form', seq(der(0x31)));
both('issuer-set', [0x32, 0x30], (id, tag) => field(id, 'form', 3, seq(der(tag, seq(CN, text(0x0c, 'a'))))));
both('issuer-attribute', [0x31, 0x2f], (id, tag) => field(id, 'form', 3, seq(der(0x31, der(tag, CN, text(0x0c, 'a'))))));
issuer('attribute-without-a-value', 'form', named(CN));
issuer('attribute-with-two-values', 'form', named(CN, text(0x0c, 'a'), text(0x0c, 'a')));
both('issuer-attribute-type', [0x07, 0x05], (id, tag) => field(id, 'form', 3, named(retag(CN, tag), text(0x0c, 'a'))));
issuer('attribute-type-without-content', 'form', named(oid(''), text(0x0c, 'a')));
issuer('attribute-type-without-an-end', 'form', named(oid('550483'), text(0x0c, 'a')));
issuer('attribute-type-not-minimal', 'form', named(oid('55048003'), text(0x0c, 'a')));
both('issuer-string', [0x0d, 0x0b], (id, tag) => field(id, 'form', 3, named(CN, text(tag, 'a'))));
both('issuer-printable-string', [0x14, 0x12], (id, tag) => field(id, 'form', 3, named(CN, text(tag, '1'))));
issuer('with-an-empty-string', 'form', named(CN, text(0x0c, '')));
issuer('not-utf-8', 'form', named(CN, text(0x0c, 'a\xff')));
issuer('with-a-surrogate-in-utf-8', 'form', named(CN, text(0x0c, '\xed\xa0\x80')));
issuer('with-another-character-in-a-printable-string', 'form', named(CN, text(0x13, 'a@b')));

const from = text(0x17, '261130000000Z'), to = text(0x17, '271201000000Z');
const validity = (id, expected, ...times) => field('validity-' + id, expected, 4, seq(...times));
validity('until-2050', 'read', from, text(0x18, '20500101000000Z'));
validity('until-2049', 'read', from, text(0x17, '491231235959Z'));
validity('until-9999', 'read', from, text(0x18, '99991231235959Z'));
validity('from-1950', 'read', text(0x17, '500101000000Z'), to);
validity('until-february-29', 'read', from, text(0x17, '280229000000Z'));
both('validity', [0x31, 0x2f], (id, tag) => field(id, 'form', 4, der(tag, from, to)));
validity('with-one-time', 'form', from);
validity('with-three-times', 'form', from, to, to);
both('utc-time', [0x19, 0x16], (id, tag) => validity('of-' + id, 'form', from, retag(to, tag)));
both('generalized-time', [0x19, 0x17], (id, tag) => validity('of-' + id, 'form', from, text(tag, '20500101000000Z')));
validity('until-2049-in-generalized-time', 'form', from, text(0x18, '20491231235959Z'));
validity('without-seconds', 'form', from, text(0x17, '2712010000Z'));
validity('with-an-offset', 'form', from, text(0x17, '271201000000+0000'));
validity('without-z', 'form', from, text(0x17, '271201000000'));
validity('with-a-fraction', 'form', from, text(0x18, '20500101000000.5Z'));
validity('with-a-fraction-in-utc-time', 'form', from, text(0x17, '271201000000.5Z'));
validity('with-month-13', 'form', from, text(0x17, '271301000000Z'));
validity('with-february-30', 'form', from, text(0x17, '280230000000Z'));
validity('with-february-29-in-a-common-year', 'form', from, text(0x17, '270229000000Z'));
validity('with-hour-24', 'form', from, text(0x17, '271201240000Z'));
validity('with-second-60', 'form', from, text(0x17, '271201000060Z'));

// The two times that a reader takes from the root, on both sides of the years 49 and 50.
const periods = {
  'validity-from-1950': ['1950-01-01T00:00:00Z', '2027-12-01T00:00:00Z'],
  'validity-until-2049': ['2026-11-30T00:00:00Z', '2049-12-31T23:59:59Z'],
  'validity-until-2050': ['2026-11-30T00:00:00Z', '2050-01-01T00:00:00Z'],
  'validity-until-9999': ['2026-11-30T00:00:00Z', '9999-12-31T23:59:59Z'],
};
for (const item of roots) if (item.id in periods) item.validity = periods[item.id];

const label = 'CertConcord synthetic ML-DSA-87 test root';
const subject = (id, expected, value) => field('subject-' + id, expected, 5, value);
subject('of-another-name', 'chain', named(CN, text(0x0c, label + '2')));
subject('in-another-case', 'chain', named(CN, text(0x0c, label.toLowerCase())));
subject('with-two-spaces', 'chain', named(CN, text(0x0c, 'CertConcord  synthetic ML-DSA-87 test root')));
subject('in-a-printable-string', 'chain', named(CN, text(0x13, label)));
subject('without-a-set', 'form', seq());
subject('not-utf-8', 'form', named(CN, text(0x0c, 'a\xff')));

const [keyAlgorithm, key] = parts(elements(fields[6])[0].content), raw = elements(key)[0].content;
const publicKey = (id, expected, ...list) => field('key-' + id, expected, 6, seq(...list));
publicKey('with-another-last-byte', 'chain', keyAlgorithm, der(3, raw.subarray(0, -1), Buffer.from([raw.at(-1) ^ 1])));
publicKey('of-another-algorithm', 'form', OTHER, key);
publicKey('with-an-unused-bit', 'form', keyAlgorithm, der(3, hex('01'), raw.subarray(1)));
publicKey('one-byte-shorter', 'form', keyAlgorithm, der(3, raw.subarray(0, -1)));
publicKey('one-byte-longer', 'form', keyAlgorithm, der(3, raw, hex('00')));
publicKey('without-bits', 'form', keyAlgorithm);
both('key-bits', [0x04, 0x02], (id, tag) => field(id, 'form', 6, seq(keyAlgorithm, retag(key, tag))));
field('no-key', 'form', 6);

const after = (id, expected, ...list) => field(id, expected, 7, ...list), X = fields[7];
after('both-unique-identifiers', 'read', hex('810200ff'), hex('820200ff'), X);
after('second-unique-identifier', 'read', hex('820200ff'), X);
after('unique-identifiers-in-another-order', 'form', hex('820200ff'), hex('810200ff'), X);
after('first-unique-identifier-twice', 'form', hex('810200ff'), hex('810200ff'), X);
after('unique-identifier-after-the-extensions', 'form', X, hex('810200ff'));
after('unique-identifier-constructed', 'form', hex('a10200ff'), X);
after('unique-identifier-with-a-set-unused-bit', 'form', hex('810201ff'), X);
after('unique-identifier-with-unused-bits-and-no-bits', 'form', hex('810103'), X);
after('unique-identifier-without-content', 'form', hex('8100'), X);
after('null-after-the-key', 'form', hex('0500'), X);
both('extensions', [0xa4, 0xa2], (id, tag) => after(id, 'form', retag(X, tag)));
after('extensions-twice', 'form', X, X);
after('extensions-without-a-list', 'form', der(0xa3));
after('extensions-with-two-lists', 'form', der(0xa3, seq(constraints, usage), seq(usage)));
both('extension-list', [0x31, 0x2f], (id, tag) => after(id, 'form', der(0xa3, der(tag, constraints, usage))));
extensions('empty-extension-list', 'form');

const UNKNOWN = '883703', C = '551d13', U = '551d0f', E = '551d25';
const unknown = (id, expected, ...list) => extensions('extension-' + id, expected, constraints, usage, seq(...list));
unknown('unknown', 'read', oid(UNKNOWN), octets(hex('0500')));
unknown('unknown-and-critical', 'read', oid(UNKNOWN), TRUE, octets(hex('0500')));
unknown('unknown-and-not-der', 'read', oid(UNKNOWN), octets(hex('ff')));
unknown('without-a-value', 'form', oid(UNKNOWN));
unknown('with-only-a-critical-flag', 'form', oid(UNKNOWN), TRUE);
unknown('without-content', 'form');
unknown('critical-false', 'form', oid(UNKNOWN), hex('010100'), octets());
unknown('critical-not-der-true', 'form', oid(UNKNOWN), hex('0101fe'), octets());
unknown('critical-of-two-bytes', 'form', oid(UNKNOWN), hex('0102ffff'), octets());
both('extension-critical', [0x02, 0x00], (id, tag) => extensions(id, 'form', constraints, usage, seq(oid(UNKNOWN), retag(TRUE, tag), octets())));
unknown('with-two-critical-flags', 'form', oid(UNKNOWN), TRUE, TRUE, octets());
unknown('with-two-values', 'form', oid(UNKNOWN), octets(), octets());
unknown('with-three-values', 'form', oid(UNKNOWN), octets(), octets(), octets());
both('extension-value', [0x05, 0x03], (id, tag) => extensions(id, 'form', constraints, usage, seq(oid(UNKNOWN), retag(octets(), tag))));
both('extension-identifier', [0x07, 0x05], (id, tag) => extensions(id, 'form', constraints, usage, seq(retag(oid(UNKNOWN), tag), octets())));
unknown('identifier-one-byte-shorter', 'read', oid('8837'), octets(hex('0500')));
unknown('identifier-with-an-open-end', 'form', oid('883783'), octets(hex('0500')));
unknown('identifier-not-minimal', 'form', oid('88378003'), octets(hex('0500')));
both('extension', [0x31, 0x2f], (id, tag) => extensions(id, 'form', constraints, usage, der(tag, oid(UNKNOWN), octets())));
extensions('unknown-extension-twice', 'form', constraints, usage, seq(oid(UNKNOWN), octets()), seq(oid(UNKNOWN), TRUE, octets()));
extensions('basic-constraints-twice', 'form', constraints, constraints, usage);
extensions('key-usage-twice', 'form', constraints, usage, usage);
// Other extensions of RFC 5280 change what a certificate may be used for, and no reader applies them.
unknown('subject-key-identifier', 'form', oid('551d0e'), octets(octets(hex('01'))));
unknown('authority-key-identifier', 'form', oid('551d23'), octets(seq(hex('800101'))));
unknown('name-constraints', 'form', oid('551d1e'), TRUE, octets(hex('3000')));
unknown('certificate-policies', 'form', oid('551d20'), octets(seq(seq(oid('551d2000')))));
unknown('under-the-same-arc-with-more-bytes', 'form', oid('551d2501'), octets(hex('0500')));
unknown('of-the-next-arc', 'read', oid('551e13'), octets(hex('0500')));
unknown('of-the-previous-arc', 'read', oid('551c13'), octets(hex('0500')));

const ca = (id, expected, ...value) => extensions('constraints-' + id, expected, seq(oid(C), TRUE, octets(...value)), usage);
extensions('constraints-not-critical', 'read', seq(oid(C), octets(seq(TRUE))), usage);
extensions('no-constraints', 'chain', usage);
ca('without-ca', 'chain', seq());
ca('with-path-length-0', 'read', seq(TRUE, hex('020100')));
ca('with-path-length-1', 'read', seq(TRUE, hex('020101')));
ca('with-path-length-and-no-ca', 'form', seq(hex('020100')));
ca('with-a-negative-path-length', 'form', seq(TRUE, hex('0201ff')));
ca('with-a-path-length-not-minimal', 'form', seq(TRUE, hex('02020001')));
ca('with-two-path-lengths', 'form', seq(TRUE, hex('020100'), hex('020100')));
both('constraints-path-length', [0x03, 0x01], (id, tag) => ca(id.slice(12), 'form', seq(TRUE, Buffer.from([tag, 1, 0]))));
ca('ca-false', 'form', seq(hex('010100')));
ca('ca-not-der-true', 'form', seq(hex('0101fe')));
ca('ca-of-two-bytes', 'form', seq(hex('0102ffff')));
both('constraints-ca', [0x02, 0x00], (id, tag) => ca(id.slice(12), 'form', seq(retag(TRUE, tag))));
both('constraints-list', [0x31, 0x2f], (id, tag) => ca(id.slice(12), 'form', der(tag, TRUE)));
ca('without-a-list', 'form');
ca('with-two-lists', 'form', seq(TRUE), seq(TRUE));

const use = (id, expected, value) => extensions('usage-' + id, expected, constraints, seq(oid(U), TRUE, octets(hex(value))));
extensions('no-key-usage', 'read', constraints);
extensions('usage-not-critical', 'read', constraints, seq(oid(U), octets(hex('03020204'))));
use('certificate-and-crl-signing', 'read', '03020106');
use('every-bit', 'read', '030307ff80');
use('certificate-signing-with-zero-bits', 'read', '03020004');
use('crl-signing-only', 'chain', '03020102');
use('key-agreement-only', 'chain', '03020308');
use('every-bit-but-certificate-signing', 'chain', '030307fb80');
use('digital-signature-only', 'chain', '03020780');
use('decipher-only', 'chain', '0303070080');
use('zero-bits', 'form', '03020700');
use('no-bits', 'form', '030100');
use('no-content', 'form', '0300');
use('eight-unused-bits', 'form', '0303080400');
use('set-unused-bit', 'form', '03020306');
use('certificate-signing-in-an-unused-bit', 'form', '03020384');
use('two-bit-strings', 'form', '0302020403020204');
use('bits-tag-larger', 'form', '04020204');
use('bits-tag-smaller', 'form', '02020204');

const purposes = (id, expected, ...value) => extensions('purposes-' + id, expected, constraints, usage, seq(oid(E), octets(...value)));
purposes('for-timestamping', 'read', seq(oid('2b06010505070308')));
purposes('for-another-use', 'read', seq(oid('2b06010505070301')));
purposes('empty', 'form', seq());
purposes('without-a-list', 'form');
purposes('with-two-lists', 'form', seq(oid('2b06010505070308')), seq(oid('2b06010505070308')));
both('purposes-list', [0x31, 0x2f], (id, tag) => purposes(id.slice(9), 'form', der(tag, oid('2b06010505070308'))));
both('purposes-identifier', [0x07, 0x05], (id, tag) => purposes(id.slice(9), 'form', seq(retag(oid('2b06010505070308'), tag))));
purposes('with-an-open-identifier', 'form', seq(oid('2b06010505070388')));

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
