// Builds vectors/timestamp-certificate-purpose.json: the certificate that signs an ML-DSA-87
// timestamp token must be one for timestamping. The forms hold only the bytes after the public
// key of a certificate and need no signature. The tokens and their certificates are signed
// with keys that exist only in memory, so a rebuild yields new, equally valid ones. An optional
// argument names another output file. The RSA cases are changed copies of stored responses and
// need no signature.
import {sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {elements} from '../reference/fixed-timestamp-token.mjs';
import {digest, hex, issue, newRoot, newSigner, octets, oid, utcTime} from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const operation = read('operation-evidence.json');
const text = value => value.toString('base64');

function header(tag, length) {
  if (length < 0x80) return Buffer.from([tag, length]);
  const size = length.toString(16);
  const bytes = hex(size.length % 2 ? '0' + size : size);
  return Buffer.concat([Buffer.from([tag, 0x80 | bytes.length]), bytes]);
}
function der(tag, ...parts) {
  const content = Buffer.concat(parts);
  return Buffer.concat([header(tag, content.length), content]);
}
const seq = (...parts) => der(0x30, ...parts);
const retag = (value, tag) => Buffer.concat([Buffer.from([tag]), value.subarray(1)]);

const TRUE = hex('0101ff'), PURPOSE = '551d25', USAGE = '551d0f';
const TIMESTAMPING = oid('2b06010505070308'), TLS_SERVER = oid('2b06010505070301');
const CODE_SIGNING = oid('2b06010505070303'), ANY = oid('551d2500');
const constraints = seq(oid('551d13'), TRUE, octets(seq()));
const purposes = (...list) => seq(oid(PURPOSE), TRUE, octets(seq(...list)));
const usage = (bits, ...critical) => seq(oid(USAGE), ...critical, octets(hex(bits)));
const SIGNING = usage('03020780', TRUE), GOOD = purposes(TIMESTAMPING);
const field = (...list) => der(0xa3, seq(...list));

const forms = [];
const form = (id, expected, bytes) =>
  forms.push({id, afterPublicKeyHex: bytes.toString('hex'), expected});
const P = 'key-purpose', U = 'key-usage';
const purpose = (id, ...list) => form(id, P, field(constraints, SIGNING, ...list));
const used = (id, expected, ...list) => form(id, expected, field(constraints, GOOD, ...list));

form('issued', 'read', field(constraints, SIGNING, GOOD));
form('other-order', 'read', field(GOOD, SIGNING, constraints));
form('no-other-extension', 'read', field(GOOD));
form('unique-identifier-before', 'read', Buffer.concat([hex('810200ff'), field(SIGNING, GOOD)]));
form('unknown-critical-extension', 'read', field(SIGNING, GOOD, seq(oid('883703'), TRUE, octets(hex('0500')))));
form('nothing-after-the-public-key', P, Buffer.alloc(0));
form('field-tag-larger', P, der(0xa4, seq(SIGNING, GOOD)));
form('field-tag-smaller', P, der(0xa2, seq(SIGNING, GOOD)));
form('two-fields', P, Buffer.concat([field(SIGNING, GOOD), field(SIGNING, GOOD)]));
form('no-list', P, der(0xa3));
form('two-lists', P, der(0xa3, seq(SIGNING, GOOD), seq()));
form('list-tag-larger', P, der(0xa3, der(0x31, SIGNING, GOOD)));
form('list-tag-smaller', P, der(0xa3, der(0x2f, SIGNING, GOOD)));
form('empty-list', P, field());

purpose('no-purpose');
purpose('tls-server', purposes(TLS_SERVER));
purpose('code-signing', purposes(CODE_SIGNING));
purpose('any-purpose', purposes(ANY));
purpose('timestamping-and-code-signing', purposes(TIMESTAMPING, CODE_SIGNING));
purpose('code-signing-and-timestamping', purposes(CODE_SIGNING, TIMESTAMPING));
purpose('timestamping-twice-in-one-extension', purposes(TIMESTAMPING, TIMESTAMPING));
purpose('no-purpose-in-the-extension', purposes());
purpose('two-equal-extensions', GOOD, GOOD);
purpose('second-extension-for-tls', GOOD, purposes(TLS_SERVER));
purpose('first-extension-for-tls', purposes(TLS_SERVER), GOOD);
const withFlag = (id, ...flag) => purpose(id, seq(oid(PURPOSE), ...flag, octets(seq(TIMESTAMPING))));
withFlag('not-critical');
withFlag('critical-false', hex('010100'));
withFlag('critical-not-der-true', hex('010101'));
withFlag('critical-of-two-bytes', hex('0102ffff'));
withFlag('critical-without-content', hex('0100'));
withFlag('critical-tag-larger', hex('0201ff'));
withFlag('critical-tag-smaller', hex('0001ff'));
withFlag('critical-twice', TRUE, TRUE);
const withValue = (id, ...value) => purpose(id, seq(oid(PURPOSE), TRUE, ...value));
withValue('no-value');
withValue('value-tag-larger', der(0x05, seq(TIMESTAMPING)));
withValue('value-tag-smaller', der(0x03, seq(TIMESTAMPING)));
withValue('element-after-the-value', octets(seq(TIMESTAMPING)), hex('0500'));
withValue('empty-value', octets(Buffer.alloc(0)));
withValue('two-purpose-lists', octets(Buffer.concat([seq(TIMESTAMPING), seq(TIMESTAMPING)])));
withValue('purpose-list-tag-larger', octets(der(0x31, TIMESTAMPING)));
withValue('purpose-list-tag-smaller', octets(der(0x2f, TIMESTAMPING)));
withValue('length-not-minimal', octets(Buffer.concat([hex('30810a'), TIMESTAMPING])));
purpose('extension-tag-larger', retag(GOOD, 0x31));
purpose('extension-tag-smaller', retag(GOOD, 0x2f));
const identified = (id, value) => purpose(id, seq(value, TRUE, octets(seq(TIMESTAMPING))));
identified('extension-identifier-tag-larger', hex('0703551d25'));
identified('extension-identifier-tag-smaller', hex('0503551d25'));
identified('next-extension-identifier', hex('0603551d26'));
identified('previous-extension-identifier', hex('0603551d24'));
identified('extension-identifier-one-byte-longer', hex('0604551d2501'));
identified('extension-identifier-one-byte-shorter', hex('0602551d'));
purpose('purpose-tag-larger', purposes(retag(TIMESTAMPING, 0x07)));
purpose('purpose-tag-smaller', purposes(retag(TIMESTAMPING, 0x05)));
purpose('next-purpose', purposes(oid('2b06010505070309')));
purpose('previous-purpose', purposes(oid('2b06010505070307')));
purpose('purpose-one-byte-longer', purposes(oid('2b0601050507030801')));
purpose('purpose-one-byte-shorter', purposes(oid('2b060105050703')));

used('no-key-usage', 'read');
used('non-repudiation-only', 'read', usage('03020640', TRUE));
used('digital-signature-and-non-repudiation', 'read', usage('030206c0', TRUE));
used('digital-signature-and-certificate-signing', 'read', usage('03020284', TRUE));
used('digital-signature-and-decipher-only', 'read', usage('0303078080', TRUE));
used('digital-signature-with-zero-bits', 'read', usage('03020080', TRUE));
used('key-usage-not-critical', 'read', usage('03020780'));
used('key-encipherment-only', U, usage('03020520', TRUE));
used('certificate-signing-only', U, usage('03020204', TRUE));
used('every-bit-but-the-first-two', U, usage('0303073f80', TRUE));
used('decipher-only', U, usage('0303070080', TRUE));
used('zero-bits', U, usage('03020700', TRUE));
used('no-bits', U, usage('030100', TRUE));
used('no-content', U, usage('0300', TRUE));
used('non-repudiation-in-an-unused-bit', U, usage('03020740', TRUE));
used('set-bit-after-the-used-ones', U, usage('030207c0', TRUE));
used('set-bit-after-the-used-ones-of-two-bytes', U, usage('0303078040', TRUE));
used('eight-unused-bits', U, usage('03020880', TRUE));
used('eight-unused-bits-of-two-bytes', U, usage('0303088000', TRUE));
used('bits-tag-larger', U, usage('04020780', TRUE));
used('bits-tag-smaller', U, usage('02020780', TRUE));
used('two-bit-strings', U, usage('0302078003020780', TRUE));
used('no-bit-string', U, usage('', TRUE));
used('two-key-usages', U, SIGNING, SIGNING);
used('second-key-usage-for-encipherment', U, SIGNING, usage('03020520', TRUE));
used('key-usage-tag-larger', U, retag(SIGNING, 0x31));
used('key-usage-tag-smaller', U, retag(SIGNING, 0x2f));
used('key-usage-critical-tag-larger', U, usage('03020780', hex('0201ff')));
used('key-usage-critical-tag-smaller', U, usage('03020780', hex('0001ff')));
used('key-usage-critical-false', U, usage('03020780', hex('010100')));
used('key-usage-critical-twice', U, usage('03020780', TRUE, TRUE));
const usageValue = (id, ...value) => used(id, U, seq(oid(USAGE), TRUE, ...value));
usageValue('key-usage-without-a-value');
usageValue('key-usage-value-tag-larger', der(0x05, hex('03020780')));
usageValue('key-usage-value-tag-smaller', der(0x03, hex('03020780')));
usageValue('element-after-the-key-usage', octets(hex('03020780')), hex('0500'));
used('two-elements-after-the-key-usage', U,
  seq(oid(USAGE), octets(hex('03020780')), hex('0500'), hex('0500')));
form('both-wrong', P, field(usage('03020520', TRUE), purposes(TLS_SERVER)));

// Certificates with these extensions, all for the same key and issued by one root.
const validity = [utcTime('261101000000Z'), utcTime('351201000000Z')];
const issuer = newRoot({validity});
let serial = 0x4100;
function signerWith(...extensions) {
  const signer = newSigner({issuer, serial: (serial++).toString(16), validity});
  const [tbs, algorithm] = elements(elements(signer.certificate)[0].content);
  const signed = seq(...elements(tbs.content).slice(0, -1).map(node => node.raw), field(...extensions));
  return {...signer, certificate: seq(signed, algorithm.raw,
    der(0x03, Buffer.from([0]), sign(null, signed, issuer.key.privateKey)))};
}
const signers = {
  timestamping: signerWith(constraints, SIGNING, GOOD),
  'no-purpose': signerWith(constraints, SIGNING),
  'tls-server': signerWith(constraints, SIGNING, purposes(TLS_SERVER)),
  'code-signing': signerWith(constraints, SIGNING, purposes(CODE_SIGNING)),
  'timestamping-and-code-signing': signerWith(constraints, SIGNING, purposes(TIMESTAMPING, CODE_SIGNING)),
  'not-critical': signerWith(constraints, SIGNING, seq(oid(PURPOSE), octets(seq(TIMESTAMPING)))),
  'any-purpose': signerWith(constraints, SIGNING, purposes(ANY)),
  'no-key-usage': signerWith(constraints, GOOD),
  'non-repudiation-only': signerWith(constraints, usage('03020640', TRUE), GOOD),
  'key-encipherment-only': signerWith(constraints, usage('03020520', TRUE), GOOD),
  'unknown-critical-extension': signerWith(constraints, SIGNING, GOOD,
    seq(oid('883703'), TRUE, octets(hex('0500')))),
};
const tokens = {}, records = {};
function keep(name, covered, genTime, signer, number) {
  const {tokenDerSha256, tokenDerBase64} = issue(covered, genTime, number, undefined, {signer: signers[signer]});
  tokens[name] = {genTime, accuracySeconds: 1, tokenDerSha256, tokenDerBase64};
}
const GEN_TIME = '20261130000000Z';
const cases = Object.keys(signers).map(id => {
  keep(id, operation, GEN_TIME, id, '0701');
  return {id, token: id, expected: ['timestamping', 'no-key-usage', 'non-repudiation-only',
    'unknown-critical-extension'].includes(id) ? 'read' : id === 'key-encipherment-only' ? U : P};
});
function renew(name, earlier, signer) {
  records[name] = Buffer.from(JSON.stringify({format: 'synthetic-token-renewal-record-v1',
    tokenDerBase64: tokens[earlier].tokenDerBase64, rootCertificateDerBase64: text(issuer.certificate)}), 'utf8');
  keep(name, records[name], '20270301000000Z', signer, '0702');
}
renew('renewed', 'timestamping', 'timestamping');
renew('renewed-under-tls-server', 'timestamping', 'tls-server');
renew('tls-server-renewed', 'tls-server', 'timestamping');
const chain = (id, expected, ...names) => ({id, validationTime: '2028-01-01T00:00:00Z',
  evidence: {record: 'operation', root: 'root', trusted: ['root'],
    chain: names.map((name, index) => index ? {token: name, record: name} : {token: name})}, expected});
const BAD = 'token-not-verified';
const chains = [
  chain('timestamping', 'counts', 'timestamping'),
  chain('tls-server', BAD, 'tls-server'),
  chain('key-encipherment-only', BAD, 'key-encipherment-only'),
  chain('renewed', 'counts', 'timestamping', 'renewed'),
  chain('renewed-under-tls-server', BAD, 'timestamping', 'renewed-under-tls-server'),
  chain('tls-server-renewed', BAD, 'tls-server', 'tls-server-renewed'),
];

// Changed copies of the stored RSA responses
// The changes that put other content into the element at the path, with new outer lengths.
function replaced(bytes, path, content) {
  const outer = [];
  let at = 0, node = {content: bytes};
  for (const index of path) {
    const list = elements(node.content);
    const next = list.at(index);
    at += list.slice(0, list.indexOf(next)).reduce((sum, item) => sum + item.raw.length, 0);
    const size = next.raw.length - next.content.length;
    outer.push({at, size, length: next.content.length, tag: next.tag});
    at += size;
    node = next;
  }
  const changes = [{at, remove: node.content.length, insertHex: content.toString('hex')}];
  let more = content.length - node.content.length;
  for (const {at: start, size, length, tag} of outer.reverse()) {
    const other = header(tag, length + more);
    if (more !== 0) changes.unshift({at: start, remove: size, insertHex: other.toString('hex')});
    more += other.length - size;
  }
  return changes;
}
const stored = JSON.parse(read('rsa-timestamp-response.json'));
const responseOf = id =>
  Buffer.from(stored.cases.find(item => item.id === id).responseDerBase64, 'base64');
// Paths to the signed data, the extensions, the name of the signer and its digest algorithm
const SIGNED = [0, 1, 1, 0];
const EXTENSIONS = [...SIGNED, 3, 0, 0, -1, 0], NAME = [...SIGNED, 4, 0, 1];
const DIGEST = [...SIGNED, 4, 0, 2, 0];
const at = (bytes, path) =>
  path.reduce((node, index) => elements(node.content).at(index), {content: bytes});
const rsa = [];
function rsaCase(id, expected, of, ...edits) {
  const bytes = responseOf(of);
  const changes = edits.flatMap(
    ([path, content]) => replaced(bytes, path, content(at(bytes, path))));
  // Two edits of one response keep every length.
  if (edits.length > 1 && changes.some(change => change.insertHex.length !== 2 * change.remove))
    throw Error(id);
  rsa.push({id, of, in: 'response', changes: changes.sort((a, b) => a.at - b.at), expected});
}
const extensions = change => [EXTENSIONS, ({content}) => {
  const [constraints, usage, purpose, ...others] = elements(content).map(node => node.raw);
  return Buffer.concat(change({constraints, usage, purpose, others}));
}];
const swap = (raw, from, to) => {
  const text = raw.toString('hex');
  if (text.split(from).length !== 2) throw Error(from);
  return hex(text.replace(from, to));
};
const purposeOf = value => extensions(({constraints, usage, others}) =>
  [constraints, usage, hex(value), ...others]);
const usageOf = value => extensions(({constraints, usage, purpose, others}) =>
  [constraints, swap(usage, '03020780', value), purpose, ...others]);
const TLS = '30160603551d250101ff040c300a06082b06010505070301';
const serialNumber = [NAME, ({content}) => {
  const other = Buffer.from(content);
  other[other.length - 1] ^= 1;
  return other;
}];
rsaCase('rsa-no-purpose', 'certificate-purpose', 'stored-response',
  extensions(({constraints, usage, others}) => [constraints, usage, ...others]));
rsaCase('rsa-tls-server', 'certificate-purpose', 'stored-response', purposeOf(TLS));
rsaCase('rsa-code-signing', 'certificate-purpose', 'stored-response',
  purposeOf(TLS.replace(/01$/, '03')));
rsaCase('rsa-any-purpose', 'certificate-purpose', 'stored-response',
  purposeOf('30120603551d250101ff040830060604551d2500'));
rsaCase('rsa-timestamping-and-code-signing', 'certificate-purpose', 'stored-response',
  purposeOf('30200603551d250101ff0416301406082b0601050507030806082b06010505070303'));
rsaCase('rsa-not-critical', 'certificate-purpose', 'stored-response',
  purposeOf('30130603551d25040c300a06082b06010505070308'));
rsaCase('rsa-key-encipherment-only', 'certificate-purpose', 'stored-response', usageOf('03020520'));
rsaCase('rsa-no-key-usage', 'certificate-chain', 'stored-response',
  extensions(({constraints, purpose, others}) => [constraints, purpose, ...others]));
rsaCase('rsa-non-repudiation-only', 'certificate-chain', 'stored-response', usageOf('03020640'));
rsaCase('rsa-unknown-critical-extension', 'certificate-chain', 'stored-response',
  extensions(({constraints, usage, purpose, others}) =>
    [constraints, usage, purpose, ...others, hex('300c06038837030101ff04020500')]));
// The root has issued itself, and the name in SignerInfo is not signed: the chain is valid.
const ROOT_INSIDE = 'root-in-place-of-the-certificate';
rsaCase('rsa-root-as-the-signer', 'certificate-purpose', ROOT_INSIDE, [NAME, () => {
  const [, serial, , issuer] = elements(at(responseOf(ROOT_INSIDE), [...SIGNED, 3, 0, 0]).content);
  return Buffer.concat([issuer.raw, serial.raw]);
}]);
rsaCase('rsa-tls-server-and-another-serial-number', 'signer-name', 'stored-response',
  purposeOf(TLS), serialNumber);
rsaCase('rsa-another-root-and-another-serial-number', 'signer-name', 'another-root', serialNumber);
// Damaged certificates: every result has the name of a rule.
const CERTIFICATE = [...SIGNED, 3, 0], FIELDS = [...CERTIFICATE, 0], KEY = [...FIELDS, 6];
const kept = (from, to) => ({content}) =>
  Buffer.concat(elements(content).slice(from, to).map(node => node.raw));
const nothing = () => Buffer.alloc(0);
const damaged = (id, expected, ...edit) => rsaCase('rsa-certificate-' + id, expected, 'stored-response', edit);
damaged('without-content', 'token-form', CERTIFICATE, nothing);
damaged('with-two-fields', 'token-form', FIELDS, kept(0, 2));
damaged('without-a-public-key', 'token-form', FIELDS, kept(0, 6));
damaged('without-extensions', 'certificate-purpose', FIELDS, kept(0, 7));
damaged('with-a-damaged-length', 'token-form', FIELDS, ({content}) => {
  const other = Buffer.from(content);
  other[1] = 0x7f;
  other[2 + 0x7f + 1] = 0xff;
  return other;
});
damaged('without-a-version', 'certificate-chain', FIELDS, kept(1));
damaged('with-an-empty-key', 'certificate-chain', KEY, nothing);
damaged('with-an-empty-validity', 'certificate-chain', [...FIELDS, 4], nothing);
damaged('with-another-time-tag', 'certificate-chain', [...FIELDS, 4],
  ({content}) => retag(content, 0x16));
damaged('without-a-signature', 'certificate-chain', CERTIFICATE, kept(0, 1));
damaged('with-another-outer-algorithm', 'certificate-chain', [...CERTIFICATE, 1],
  ({content}) => swap(content, '2a864886f70d01010b', '2a864886f70d01010c'));
damaged('with-another-signature-tag', 'certificate-chain', CERTIFICATE, ({content}) => {
  const [fields, algorithm, {raw}] = elements(content);
  return Buffer.concat([fields.raw, algorithm.raw, retag(raw, 0x04)]);
});
damaged('with-unused-signature-bits', 'certificate-chain', [...CERTIFICATE, 2],
  ({content}) => Buffer.concat([hex('01'), content.subarray(1)]));
// The value of the signing time is not read, so only the signature finds the change.
rsaCase('rsa-signing-time-with-a-damaged-length', 'signature', 'stored-response',
  [[...SIGNED, 4, 0, 3], ({content}) => swap(content, '310f170d', '310f170e')]);
rsaCase('rsa-another-digest-and-another-serial-number', 'signer-algorithm', 'stored-response',
  [DIGEST, ({content}) => swap(content, '608648016503040201', '608648016503040203')],
  serialNumber);

const vector = {
  scope: 'The purpose of the certificate that signs an ML-DSA-87 RFC 3161 token. The forms hold the bytes after the public key in the signed part of a certificate and nothing else. A test signer with keys in memory issued every token and certificate and chose the genTime; no TSA took part. Every signature is valid, so only the purpose or the key usage refuses a token. The RSA cases are changed copies of stored responses, and no RSA signature was made.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  operationDeadline: JSON.parse(read('timestamp-token-chain.json')).classicalDeadline,
  rules: {
    'key-purpose': 'RFC 3161, section 2.3: one critical extended key usage extension with the value id-kp-timeStamping',
    'key-usage': 'RFC 5280, sections 4.2.1.3 and 4.2.1.12: a key usage extension, if present, allows signatures; the encoding is DER',
  },
  rootsDerBase64: {root: text(issuer.certificate)},
  recordsBase64: Object.fromEntries(Object.entries(records).map(([name, value]) => [name, text(value)])),
  rsaRules: {
    'certificate-purpose': 'The certificate meets both rules above. This is checked after signer-name and before certificate-chain.',
  },
  tokens, forms, cases, chains, rsa,
};
for (const [name, item] of Object.entries(tokens))
  if (digest('sha256', Buffer.from(item.tokenDerBase64, 'base64')) !== item.tokenDerSha256) throw Error(name);
writeFileSync(process.argv[2] ?? new URL('../vectors/timestamp-certificate-purpose.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
