// Builds vectors/timestamp-token-versions.json: the three versions in a timestamp token and the order
// of its signed attributes. The ML-DSA-87 tokens are signed with keys that exist only in memory,
// so a rebuild yields new, equally valid ones. No signature covers the versions of SignedData and
// SignerInfo, so these cases are changed copies of one token. The RSA cases are changed copies of
// the stored response and need no signature. An optional argument names another output file.
import {createHash, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {elements} from '../reference/fixed-timestamp-token.mjs';
import {TRUE, apply, der, hex, octets, oid, parts, replaceContent, seq, walk} from './changed-certificates.mjs';
import {issue, newRoot, newSigner, utcTime} from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const operation = read('operation-evidence.json');
const stored = JSON.parse(read('rsa-timestamp-response.json'));
const base64 = value => value.toString('base64'), bytes = value => Buffer.from(value, 'base64');

// Other contents of the INTEGER whose content is `right`. The one in two bytes has the same value.
const others = (right, ...values) => [...values.map(value => [String(value), '0' + value]), ['minus-1', 'ff'],
  [right + '-in-two-bytes', '000' + right], ['256', '0100'], ['without-content', '']];
const DATA = others(3, 0, 1, 2, 4, 5), SIGNER = others(1, 0, 2, 3), INFO = others(1, 0, 2);

// The changed copies for the two versions that no signature covers. The path is that of SignedData.
function outerVersions(raw, path, prefix, data, signer) {
  const dataVersion = [...path, 0], signerVersion = [...path, 4, 0, 0];
  const change = (at, value) => replaceContent(raw, at, hex(value));
  return [
    ...DATA.map(([name, value]) =>
      ({id: `${prefix}signed-data-version-${name}`, changes: change(dataVersion, value), expected: data})),
    ...SIGNER.map(([name, value]) =>
      ({id: `${prefix}signer-version-${name}`, changes: change(signerVersion, value), expected: signer})),
    {id: prefix + 'the-two-versions-exchanged',
      changes: [...change(dataVersion, '01'), ...change(signerVersion, '03')], expected: data},
  ];
}

const validity = [utcTime('261101000000Z'), utcTime('351201000000Z')];
const authority = newRoot({validity}), signer = newSigner({issuer: authority, serial: '7300', validity});
const tokens = {}, recordsBase64 = {};
function keep(id, covered, genTime, number, form = {}, changes = []) {
  const token = apply(bytes(issue(covered, genTime, number, undefined, {signer, ...form}).tokenDerBase64), changes);
  tokens[id] = {genTime, accuracySeconds: 1,
    tokenDerSha256: createHash('sha256').update(token).digest('hex'), tokenDerBase64: base64(token)};
  return token;
}
const exchange = at => ([...list]) => {
  [list[at], list[at + 1]] = [list[at + 1], list[at]];
  return list;
};
const infoVersion = value => ({info: raw => apply(raw, replaceContent(raw, [0], hex(value)))});
const R = 'read', ORDER = 'attribute-order', RIGHT = 'right-versions-and-order';
const cases = [];
const signed = (id, expected, form) => {
  cases.push({id, token: id, expected});
  return keep(id, operation, '20261130000000Z', '0b01', form);
};
const right = signed(RIGHT, R);
for (const [name, value] of INFO) signed('tst-info-version-' + name, 'tst-info-version', infoVersion(value));
['first', 'middle', 'last'].forEach((name, at) =>
  signed(name + '-two-attributes-exchanged', ORDER, {order: exchange(at)}));
signed('attributes-reversed', ORDER, {order: list => [...list].reverse()});
signed('first-attribute-last', ORDER, {order: ([first, ...rest]) => [...rest, first]});
signed('last-attribute-first', ORDER, {order: list => [list.at(-1), ...list.slice(0, -1)]});
// 2.999.4 and 2.999.5: two attributes of one length, which come before the others
const two = ['883704', '883705'].map(type => seq(oid(type), der(0x31, hex('0500'))));
const attributes = list => [...list, ...two];
signed('two-attributes-of-one-length-in-order', R, {attributes});
signed('two-attributes-of-one-length-exchanged', ORDER, {attributes, order: exchange(0)});
// The values of an attribute whose type the readers do not know, as the content of its set
const ONE = '020101', TWO = '020102', VALUES = 'attribute-values', UNKNOWN = '883704';
const [LONG_ONE, LONG_TWO] = [1, 2].map(byte => octets(Buffer.alloc(200, byte)).toString('hex'));
const valueSets = [
  ['two-values-in-order', ONE + TWO, R],
  ['two-values-exchanged', TWO + ONE, ORDER],
  ['three-values-in-order', '0500' + ONE + TWO, ORDER],
  ['three-values-in-the-order-of-their-bytes', ONE + TWO + '0500', R],
  ['three-values-with-the-last-two-exchanged', ONE + '0500' + TWO, ORDER],
  ['two-equal-values', ONE + ONE, R],
  ['a-value-with-content-that-is-not-der', '30020501', R],
  ['a-value-with-a-damaged-length', '040500', VALUES],
  ['a-value-with-a-length-in-two-bytes', '04810100', VALUES],
  ['a-byte-after-the-value', ONE + '00', VALUES],
  ['a-value-with-a-tag-of-two-bytes', '5f810100', VALUES],
  ['a-value-of-7f-before-one-of-80', '02017f020180', R],
  ['a-value-of-80-before-one-of-7f', '02018002017f', ORDER],
  // With these values the attribute comes after all others.
  ['two-long-values-in-order', LONG_ONE + LONG_TWO, R],
  ['two-long-values-exchanged', LONG_TWO + LONG_ONE, ORDER],
  ['a-byte-after-two-long-values', LONG_ONE + LONG_TWO + '00', VALUES],
];
const holding = value => seq(oid(UNKNOWN), der(0x31, hex(value)));
for (const [name, value, expected] of valueSets)
  signed('unknown-type-with-' + name, expected, {attributes: known => [...known, holding(value)]});
// Tokens that break two rules show which rule comes first. The key usage of the other certificate
// has keyEncipherment, which the readers refuse for an ML-DSA-87 key.
const extension = (type, value) => seq(oid(type), TRUE, octets(value));
const [tbs, algorithm] = elements(elements(signer.certificate)[0].content);
const otherTbs = seq(...parts(tbs.content).slice(0, -1), der(0xa3, seq(extension('551d13', seq()),
  extension('551d0f', hex('030205a0')), extension('551d25', seq(oid('2b06010505070308'))))));
const otherUsage = {...signer, certificate: seq(otherTbs, algorithm.raw,
  der(3, hex('00'), sign(null, otherTbs, authority.key.privateKey)))};
// An algorithm protection with SHA-384
const PROTECTION = oid('2a864886f70d010934');
const otherProtection = known => known.map(raw =>
  elements(elements(raw)[0].content)[0].raw.equals(PROTECTION) ? seq(PROTECTION, der(0x31,
    seq(seq(oid('608648016503040202')), der(0xa1, oid('608648016503040313'))))) : raw);
signed('another-algorithm-protection-and-two-values-exchanged', 'algorithm-protection',
  {attributes: known => [...otherProtection(known), holding(TWO + ONE)]});
signed('another-algorithm-protection-and-two-attributes-exchanged', ORDER,
  {attributes: otherProtection, order: exchange(0)});
signed('an-attribute-twice-and-attributes-reversed', 'repeated-attribute',
  {attributes: known => [...known, two[0], two[0]], order: list => [...list].reverse()});
signed('another-key-usage', 'key-usage', {signer: otherUsage});
signed('another-key-usage-and-two-values-exchanged', ORDER,
  {signer: otherUsage, attributes: known => [...known, holding(TWO + ONE)]});
signed('another-key-usage-and-a-byte-after-the-value', VALUES,
  {signer: otherUsage, attributes: known => [...known, holding(ONE + '00')]});
const changed = outerVersions(right, [1, 0], '', 'signed-data-version', 'signer-version');

function chain(id, first, form, expected) {
  recordsBase64[id] = base64(Buffer.from(JSON.stringify({format: 'synthetic-token-renewal-record-v1',
    tokenDerBase64: tokens[first].tokenDerBase64, rootCertificateDerBase64: base64(authority.certificate)}), 'utf8'));
  keep(id, bytes(recordsBase64[id]), '20270301000000Z', '0b02', form);
  return {id, validationTime: '2028-01-01T00:00:00Z', evidence: {record: 'operation', root: 'root',
    trusted: ['root'], chain: [{token: first}, {token: id, record: id}]}, expected};
}
const FIRST = 'signed-data-version-1', NOT = 'token-not-verified';
keep(FIRST, operation, '20261130000000Z', '0b01', {}, changed.find(({id}) => id === FIRST).changes);
const chains = [
  chain('renewal-in-the-right-form', RIGHT, {}, 'counts'),
  chain('renewal-with-tst-info-version-2', RIGHT, infoVersion('02'), NOT),
  chain('renewal-with-attributes-out-of-order', RIGHT, {order: exchange(0)}, NOT),
  chain('first-token-with-signed-data-version-1', FIRST, {}, NOT),
];

// The first token of a chain covers the operation, so a record in its link has no effect.
recordsBase64.other = base64(Buffer.from('another record'));
keep('over-another-record', bytes(recordsBase64.other), '20261130000000Z', '0b03');
const firstLink = (id, token, expected) => ({id, validationTime: '2028-01-01T00:00:00Z',
  root: 'root', trusted: ['root'], chain: [{token, record: 'other'}], expected});
const firstLinks = [
  firstLink('first-link-with-a-record-that-its-token-does-not-cover', RIGHT, 'counts'),
  firstLink('first-link-with-the-record-that-its-token-covers', 'over-another-record', NOT),
];

const item = stored.cases.find(({id}) => id === 'stored-response'), response = bytes(item.responseDerBase64);
const LIST = [1, 1, 0, 4, 0, 3], list = parts(walk(response, LIST).node.content);
const reorder = order => replaceContent(response, LIST, Buffer.concat(order));
const rsa = [
  ...outerVersions(response, [1, 1, 0], 'rsa-', 'token-form', 'token-form'),
  ...list.slice(1).map((_, at) => ({id: `rsa-attributes-${at + 1}-and-${at + 2}-exchanged`,
    changes: reorder(exchange(at)(list)), expected: ORDER})),
  // The new attribute is at its place in the order. The signature does not cover it.
  ...valueSets.map(([name, value, expected]) => ({id: 'rsa-unknown-type-with-' + name,
    changes: reorder([holding(value), ...list].sort(Buffer.compare)), expected: expected === R ? 'signature' : ORDER})),
  {id: 'rsa-attributes-reversed', changes: reorder([...list].reverse()), expected: ORDER},
];
// The TSTInfo is under the signature of the response, so these cases hold it alone.
const info = walk(response, [1, 1, 0, 2, 1, 0]).node.content;
const rsaTstInfos = [
  {id: 'rsa-tst-info-of-the-stored-response', tstInfoHex: info.toString('hex'), expected: R},
  ...INFO.map(([name, value]) => ({id: 'rsa-tst-info-version-' + name,
    tstInfoHex: infoVersion(value).info(info).toString('hex'), expected: 'token-form'})),
];

// The cases of the signed attribute vector whose changed attributes are out of order. They follow
// each earlier rule, so the vector states that their signature fails.
const {rsa: attributeCases} = JSON.parse(read('timestamp-signed-attributes.json'));
const outOfOrder = attributeCases.filter(({changes, expected}) => {
  const [now] = [apply(response, changes)].map(raw => parts(walk(raw, LIST).node.content));
  return expected === 'signature' && now.some((raw, at) => at > 0 && Buffer.compare(now[at - 1], raw) > 0);
});

const vector = {
  scope: 'The versions in a timestamp token and the order of its signed attributes. The ML-DSA-87 tokens have valid signatures. A case in changed is a changed copy of the token of the case right-versions-and-order. The RSA cases are changed copies of the response of the case stored-response in rsa-timestamp-response.json, or its TSTInfo. A test signer issued the ML-DSA-87 tokens and chose every time; no TSA took part.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  operationDeadline: JSON.parse(read('timestamp-token-chain.json')).classicalDeadline,
  rules: {
    'signed-data-version': 'RFC 5652, section 5.1: the version of SignedData is 3 if the content type is not id-data and no other type of certificate or CRL is present.',
    'signer-version': 'RFC 5652, section 5.3: the version of SignerInfo is 1 if it names the certificate by issuer and serial number.',
    'tst-info-version': 'RFC 3161, section 2.4.2: the version of TSTInfo is 1. No other version is defined.',
    'attribute-order': 'RFC 5652, section 5.3: the signed attributes are DER encoded, so they are in the order of their bytes, and so are the values of each. The RSA response vector gets this rule between certificate-identifier and signature.',
    'attribute-values': 'The rule of the signed attribute vector. RFC 5652, sections 2 and 5.3: the signed attributes are DER encoded, also those of a type that the reader does not know, so their values are whole DER elements.',
    'repeated-attribute': 'The rule of the signed attribute vector, which comes before attribute-order.',
    'algorithm-protection': 'The rule of the signed attribute vector, which comes after attribute-order for the attributes and before the rules for their values.',
    'key-usage': 'The rule of the key usage vector, which comes after the rules for the attributes.',
    signature: 'The rule of the RSA response vector after attribute-order.',
    'token-form': 'The rule of the RSA response vector, which includes the three versions.',
  },
  // The results that an earlier vector states by the earlier rules. Its bytes do not change.
  superseded: [
    ...outOfOrder.map(({id, expected}) =>
      ({vector: 'timestamp-signed-attributes.json', group: 'rsa', id, stated: expected, expected: ORDER})),
    ...[['timestamp-signed-attributes.json', 'unknown-type-with-two-values', ORDER],
      ['timestamp-signed-attributes.json', 'unknown-type-with-a-damaged-value', VALUES],
      ['timestamp-certificate-form.json', 'attribute-value-not-der', VALUES],
    ].map(([vector, id, expected]) => ({vector, group: 'cases', id, stated: R, expected})),
  ],
  rsaResponseSha256: createHash('sha256').update(response).digest('hex'),
  rootsDerBase64: {root: base64(authority.certificate)},
  recordsBase64,
  tokens,
  cases,
  changed,
  chains,
  firstLinks,
  rsa,
  rsaTstInfos,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/timestamp-token-versions.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
