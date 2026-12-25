// Builds vectors/timestamp-signer-certificate.json: which certificate an ML-DSA-87 timestamp
// token belongs to. The signed attributes name it, and the certificate in the token and the
// name in SignerInfo are not signed. Every key exists only in memory, so a rebuild yields new
// certificates and new, equally valid tokens. An optional argument names another output file.
import {readFileSync, writeFileSync} from 'node:fs';
import {elements} from '../reference/fixed-timestamp-token.mjs';
import {digest, hex, issue, newRoot, newSigner, octets, oid, signedAttribute, utcTime}
  from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const operation = read('operation-evidence.json');
const text = value => value.toString('base64');
const EMPTY = Buffer.alloc(0);

function der(tag, ...parts) {
  const content = Buffer.concat(parts);
  if (content.length < 0x80) return Buffer.concat([Buffer.from([tag, content.length]), content]);
  const size = content.length.toString(16);
  const length = hex(size.length % 2 ? '0' + size : size);
  return Buffer.concat([Buffer.from([tag, 0x80 | length.length]), length, content]);
}
const seq = (...parts) => der(0x30, ...parts);
const partsOf = bytes => elements(elements(bytes)[0].content).map(node => node.raw);

const from = utcTime('261101000000Z');
const LONG = [from, utcTime('351201000000Z')];
const issuer = newRoot({validity: [from, utcTime('361201000000Z')]});
// The first four certificates have the same key.
const signers = {
  short: newSigner({issuer, serial: '3131', validity: [from, utcTime('270601000000Z')]}),
  long: newSigner({issuer, serial: '3132', validity: LONG}),
  sameName: newSigner({issuer, serial: '3131', validity: LONG}),
  ended: newSigner({issuer, serial: '3133', validity: [from, utcTime('261115000000Z')]}),
  anotherKey: newSigner({issuer, serial: '3134', validity: LONG, ownKey: true}),
};

// The serial number and the issuer are the elements after [0] of the signed part.
const tbsOf = certificate => partsOf(partsOf(certificate)[0]);
const serialOf = signer => tbsOf(signer.certificate)[1];
const ISSUER = tbsOf(signers.short.certificate)[3];
const OTHER_NAME = tbsOf(signers.short.certificate)[5];

const GEN_TIME = '20261130000000Z';
const tokens = {}, records = {};
const bytes = {};
function keep(name, genTime, token, base) {
  bytes[name] = token;
  tokens[name] = {genTime, accuracySeconds: 1, tokenDerSha256: digest('sha256', token),
    ...(base ? {of: base, changes: changesFrom(bytes[base], token)} : {tokenDerBase64: text(token)})};
  return name;
}
// The changes that turn one token into another: before the certificate, in it and after it.
function changesFrom(old, token) {
  const span = value => {
    const signedData = elements(elements(elements(value)[0].content)[1].content)[0];
    const [certificate] = elements(elements(signedData.content)[3].content);
    const start = certificate.raw.byteOffset - value.byteOffset;
    return [0, start, start + certificate.raw.length, value.length];
  };
  const a = span(old), b = span(token), changes = [];
  for (let i = 0; i < 3; i++) {
    const was = old.subarray(a[i], a[i + 1]), is = token.subarray(b[i], b[i + 1]);
    if (was.equals(is)) continue;
    let head = 0, tail = 0;
    const most = Math.min(was.length, is.length);
    while (head < most && was[head] === is[head]) head++;
    while (tail < most - head && was.at(-1 - tail) === is.at(-1 - tail)) tail++;
    changes.push({at: a[i] + head, remove: was.length - head - tail,
      insertHex: is.subarray(head, is.length - tail).toString('hex')});
  }
  return changes;
}
const sign = (signer, {genTime = GEN_TIME, covered = operation, number = '0601', attributes} = {}) =>
  Buffer.from(issue(covered, genTime, number, undefined, {signer, attributes}).tokenDerBase64, 'base64');

const cases = [];
const add = (id, expected, token, base) => cases.push({id, token: keep(id, GEN_TIME, token, base), expected});

// The attribute with the identifier, from its parts.
const V1 = '2a864886f70d010910020c', V2 = '2a864886f70d010910022f';
const HASH = octets(hex(digest('sha256', signers.short.certificate)));
const HASH_LONG = octets(hex(digest('sha256', signers.long.certificate)));
const directory = name => der(0xa4, name);
const nameAndSerial = seq(seq(directory(ISSUER)), serialOf(signers.short));
const attributeOf = value => signedAttribute(V2, value);
const withIds = (...ids) => attributeOf(seq(seq(...ids)));
const withId = (...parts) => withIds(seq(...parts));
const signedWith = (...last) => sign(signers.short, {attributes: list => [...list.slice(0, 3), ...last]});
const id = (name, expected, ...attributes) => add(name, expected, signedWith(...attributes), 'issued');
const retag = (value, tag) => Buffer.concat([Buffer.from([tag]), value.subarray(1)]);

const FORM = 'identifier-form', ABSENT = 'no-identifier', OTHER = 'other-certificate',
  NAME = 'identifier-name', SIGNER = 'signer-name';
add('issued', 'read', sign(signers.short));
id('without-issuer-and-serial', 'read', withId(HASH));
const first = signedAttribute(V1, seq(seq(seq(octets(hex(digest('sha1', signers.short.certificate)))))));
const firstOfAnother = signedAttribute(V1, seq(seq(seq(octets(hex(digest('sha1', signers.long.certificate)))))));
id('both-versions', FORM, first, withId(HASH, nameAndSerial));
id('first-version-of-another-certificate', FORM, firstOfAnother, withId(HASH, nameAndSerial));
id('no-identifier', ABSENT);
id('first-version-only', ABSENT, first);
id('two-attributes', 'repeated-attribute', withId(HASH), withId(HASH, nameAndSerial));

id('two-values', FORM, attributeOf(Buffer.concat([seq(seq(seq(HASH))), seq(seq(seq(HASH)))])));
id('no-value', FORM, attributeOf(EMPTY));
const value = seq(seq(seq(HASH, nameAndSerial)));
id('value-tag-larger', FORM, attributeOf(retag(value, 0x31)));
id('value-tag-smaller', FORM, attributeOf(retag(value, 0x2f)));
id('with-policies', FORM, attributeOf(seq(seq(seq(HASH)), seq(seq(oid('883701'))))));
id('no-list', FORM, attributeOf(seq()));
id('list-tag-larger', FORM, attributeOf(seq(der(0x31, seq(HASH)))));
id('list-tag-smaller', FORM, attributeOf(seq(der(0x2f, seq(HASH)))));
id('two-identifiers', FORM, withIds(seq(HASH), seq(HASH_LONG)));
id('two-identifiers-other-certificate-first', FORM, withIds(seq(HASH_LONG), seq(HASH)));
id('empty-list', FORM, withIds());
id('identifier-tag-larger', FORM, withIds(der(0x31, HASH)));
id('identifier-tag-smaller', FORM, withIds(der(0x2f, HASH)));
id('empty-identifier', FORM, withId());
id('sha-256-stated', FORM, withId(seq(oid('608648016503040201')), HASH));
id('sha-512-stated', FORM, withId(seq(oid('608648016503040203')),
  octets(hex(digest('sha512', signers.short.certificate)))));
id('hash-tag-larger', FORM, withId(retag(HASH, 0x05)));
id('hash-tag-smaller', FORM, withId(retag(HASH, 0x03)));
id('name-without-a-hash', FORM, withId(nameAndSerial));
id('element-after-the-name', FORM, withId(HASH, nameAndSerial, hex('0500')));
id('name-tag-larger', FORM, withId(HASH, retag(nameAndSerial, 0x31)));
id('name-tag-smaller', FORM, withId(HASH, retag(nameAndSerial, 0x2f)));
id('name-without-a-serial-number', FORM, withId(HASH, seq(seq(directory(ISSUER)))));
id('empty-name', FORM, withId(HASH, seq()));
id('element-after-the-serial-number', FORM,
  withId(HASH, seq(seq(directory(ISSUER)), serialOf(signers.short), hex('030100'))));
const named = (names, serial = serialOf(signers.short)) => withId(HASH, seq(names, serial));
id('issuer-names-tag-larger', FORM, named(der(0x31, directory(ISSUER))));
id('issuer-names-tag-smaller', FORM, named(der(0x2f, directory(ISSUER))));
id('two-issuer-names', FORM, named(seq(directory(ISSUER), directory(ISSUER))));
id('no-issuer-name', FORM, named(seq()));
id('issuer-name-tag-larger', FORM, named(seq(der(0xa5, ISSUER))));
id('issuer-name-tag-smaller', FORM, named(seq(der(0xa3, ISSUER))));
id('serial-number-tag-larger', FORM, named(seq(directory(ISSUER)), hex('03023131')));
id('serial-number-tag-smaller', FORM, named(seq(directory(ISSUER)), hex('01023131')));
id('length-not-minimal', FORM, withId(Buffer.concat([hex('048120'), HASH.subarray(2)])));

id('hash-of-another-certificate', OTHER, withId(HASH_LONG));
id('hash-one-byte-longer', OTHER, withId(octets(Buffer.concat([HASH.subarray(2), hex('00')]))));
id('hash-one-byte-shorter', OTHER, withId(octets(HASH.subarray(2, 33))));
id('hash-of-another-certificate-with-its-serial-number', OTHER,
  withId(HASH_LONG, seq(seq(directory(ISSUER)), serialOf(signers.long))));

id('another-issuer-name', NAME, named(seq(directory(OTHER_NAME))));
id('bytes-after-the-issuer-name', NAME, named(seq(der(0xa4, ISSUER, ISSUER))));
id('issuer-name-without-content', NAME, named(seq(der(0xa4))));
id('serial-number-of-another-certificate', NAME, named(seq(directory(ISSUER)), serialOf(signers.long)));
id('serial-number-one-byte-longer', NAME, named(seq(directory(ISSUER)), hex('0203313100')));
id('serial-number-one-byte-shorter', NAME, named(seq(directory(ISSUER)), hex('020131')));

// From here on nothing is signed: only the certificate and the name in SignerInfo change.
function exchange(token, certificate, name) {
  const [type, wrapped] = partsOf(token);
  const [version, algorithms, content, certificates, infos] = partsOf(elements(wrapped)[0].content);
  const [infoVersion, sid, ...rest] = partsOf(elements(infos)[0].content);
  return seq(type, der(0xa0, seq(version, algorithms, content,
    certificate ? der(0xa0, certificate) : certificates,
    der(0x31, seq(infoVersion, name ? seq(...name) : sid, ...rest)))));
}
const nameOf = signer => [ISSUER, serialOf(signer)];
const moved = (token, to) => exchange(token, signers[to].certificate, nameOf(signers[to]));
const outside = (name, expected, certificate, sid, base = 'issued') =>
  add(name, expected, exchange(bytes[base], certificate, sid), base);
outside('certificate-and-name-exchanged', OTHER, signers.long.certificate, nameOf(signers.long));
outside('certificate-and-name-exchanged-without-issuer-and-serial', OTHER,
  signers.long.certificate, nameOf(signers.long), 'without-issuer-and-serial');
outside('certificate-with-the-same-serial-number-exchanged', OTHER, signers.sameName.certificate);
outside('only-certificate-exchanged', SIGNER, signers.long.certificate);
outside('only-serial-number-exchanged', SIGNER, null, nameOf(signers.long));
outside('signer-issuer-exchanged', SIGNER, null, [OTHER_NAME, serialOf(signers.short)]);
outside('signer-serial-number-one-byte-longer', SIGNER, null, [ISSUER, hex('0203313100')]);
outside('signer-serial-number-one-byte-shorter', SIGNER, null, [ISSUER, hex('020131')]);
outside('element-after-the-signer-serial-number', SIGNER, null, [...nameOf(signers.short), hex('0500')]);
outside('signer-without-a-serial-number', SIGNER, null, [ISSUER]);
outside('signer-without-a-name', SIGNER, null, []);

// Chains: each original and its copy with the exchanged certificate.
const chains = [];
const evidence = (...names) => ({record: 'operation', root: 'root', trusted: ['root'],
  chain: names.map((name, index) => index ? {token: name, record: name} : {token: name})});
const chain = (name, expected, validationTime, given, revocations) => chains.push({id: name,
  validationTime, evidence: given, ...(revocations && {revocations}), expected});
const MOVED = 'token-not-verified';
function renew(name, earlier, genTime, signer) {
  records[name] = Buffer.from(JSON.stringify({format: 'synthetic-token-renewal-record-v1',
    tokenDerBase64: text(bytes[earlier]), rootCertificateDerBase64: text(issuer.certificate)}), 'utf8');
  keep(name, genTime, sign(signers[signer], {genTime, covered: records[name], number: '0602'}));
}
const JANUARY = '2027-01-01T00:00:00Z', IN_2028 = '2028-01-01T00:00:00Z';
chain('certificate-ended', 'certificates-ended', IN_2028, evidence('issued'));
chain('certificate-ended-exchanged', MOVED, IN_2028, evidence('certificate-and-name-exchanged'));
chain('certificate-ended-same-serial-number', MOVED, IN_2028,
  evidence('certificate-with-the-same-serial-number-exchanged'));
const superseded = [{certificate: 'short', revokedAt: '2026-11-20T00:00:00Z', reason: 4}];
chain('superseded', 'token-after-revocation', JANUARY, evidence('issued'), superseded);
chain('superseded-exchanged', MOVED, JANUARY, evidence('certificate-and-name-exchanged'), superseded);
keep('underLong', GEN_TIME, sign(signers.long));
keep('underLongExchanged', GEN_TIME, moved(bytes.underLong, 'short'), 'underLong');
chain('valid', 'counts', IN_2028, evidence('underLong'));
chain('valid-exchanged-for-an-ended-certificate', MOVED, IN_2028, evidence('underLongExchanged'));
chain('valid-superseded-for-the-other-certificate', 'counts', JANUARY, evidence('underLong'), superseded);
keep('underEnded', GEN_TIME, sign(signers.ended));
keep('underEndedExchanged', GEN_TIME, moved(bytes.underEnded, 'long'), 'underEnded');
chain('outside-its-certificate', 'outside-its-certificates', JANUARY, evidence('underEnded'));
chain('outside-its-certificate-exchanged', MOVED, JANUARY, evidence('underEndedExchanged'));
renew('renewedLate', 'issued', '20270901000000Z', 'anotherKey');
renew('renewedLateExchanged', 'certificate-and-name-exchanged', '20270901000000Z', 'anotherKey');
chain('renewed-too-late', 'renewed-too-late', IN_2028, evidence('issued', 'renewedLate'));
chain('renewed-too-late-exchanged-before-the-renewal', MOVED, IN_2028,
  evidence('certificate-and-name-exchanged', 'renewedLateExchanged'));
chain('exchanged-after-the-renewal', 'token-not-covered', IN_2028,
  evidence('certificate-and-name-exchanged', 'renewedLate'));
// Here the token that renews is the one with the exchanged certificate.
keep('underAnotherKey', GEN_TIME, sign(signers.anotherKey));
renew('renewed', 'underAnotherKey', '20270301000000Z', 'short');
records.renewedExchanged = records.renewed;
keep('renewedExchanged', '20270301000000Z', moved(bytes.renewed, 'long'), 'renewed');
chain('renewed', 'counts', '2027-04-01T00:00:00Z', evidence('underAnotherKey', 'renewed'));
chain('renewal-ended', 'certificates-ended', IN_2028, evidence('underAnotherKey', 'renewed'));
chain('renewal-ended-exchanged', MOVED, IN_2028, evidence('underAnotherKey', 'renewedExchanged'));

const component = 'this component';
const vector = {
  scope: 'Which certificate an ML-DSA-87 RFC 3161 token belongs to. The signed attributes name it by its SHA-256 value; the certificate in the token and the name in SignerInfo are not signed. A test signer with keys in memory issued every token and chose its genTime; no TSA took part, and no certificate was revoked. The signature of every token is valid, also after an exchange.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  operationDeadline: JSON.parse(read('timestamp-token-chain.json')).classicalDeadline,
  rules: {
    'signer-name': 'RFC 5652, section 5.3: SignerInfo names the certificate of the signer by issuer and serial number',
    'repeated-attribute': 'RFC 5035, section 3, which allows one attribute of this type',
    'no-identifier': 'RFC 3161, section 2.4.2, as RFC 5816 changes it; that only the second version is read is a rule of this component',
    'identifier-form': `RFC 5035, section 3, for the one value; ${component} for the rest, because RFC 5035 allows more certificates, policies and a stated hash algorithm, and RFC 5816, section 2.2.1, allows the first version beside the second`,
    'other-certificate': 'RFC 5035, section 4: the hash is the one of the whole certificate',
    'identifier-name': 'RFC 5035, section 4: the issuer and the serial number, if present, are those of the certificate',
  },
  rootsDerBase64: {root: text(issuer.certificate)},
  certificatesDerBase64: Object.fromEntries(['short', 'long'].map(name => [name, text(signers[name].certificate)])),
  recordsBase64: Object.fromEntries(Object.entries(records).map(([name, value]) => [name, text(value)])),
  tokens, cases, chains,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/timestamp-signer-certificate.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
