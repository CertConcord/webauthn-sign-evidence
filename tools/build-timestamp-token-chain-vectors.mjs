// Builds vectors/timestamp-token-chain.json: ML-DSA-87 RFC 3161 tokens over the operation
// record, renewed by later tokens or not, with the result at a validation time.
// The keys exist only in memory, so a rebuild yields new roots and new, equally valid
// tokens. An optional argument names another output file.
import {X509Certificate} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {elements, open} from '../reference/fixed-timestamp-token.mjs';
import {digest, issue, newRoot, newSigner, root as firstRoot, utcTime} from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const load = name => JSON.parse(read(name));
const operation = read('operation-evidence.json');

// One root and one signer, each with its own key, for every name.
function authority(serial, [start, end], signerEnd = end) {
  const issuer = newRoot({validity: [utcTime(start), utcTime(end)]});
  return {root: issuer.certificate, signer: newSigner({issuer, serial, ownKey: true,
    validity: [utcTime(start), utcTime(signerEnd)]})};
}
const MIDNIGHT = '000000Z';
const authorities = {
  first: {root: firstRoot.certificate, signer: newSigner({serial: '10', ownKey: true})},
  second: authority('11', ['270601' + MIDNIGHT, '281201' + MIDNIGHT]),
  third: authority('12', ['280601' + MIDNIGHT, '300101' + MIDNIGHT]),
  rootEndsFirst: authority('13', ['261130' + MIDNIGHT, '271001' + MIDNIGHT], '271201' + MIDNIGHT),
  signerEndsFirst: authority('14', ['261130' + MIDNIGHT, '271201' + MIDNIGHT], '271001' + MIDNIGHT),
  short: authority('15', ['270601' + MIDNIGHT, '270901' + MIDNIGHT]),
  early: authority('16', ['261130' + MIDNIGHT, '281201' + MIDNIGHT]),
  lateStart: authority('17', ['261201180000Z', '271201' + MIDNIGHT]),
  other: authority('18', ['261130' + MIDNIGHT, '281201' + MIDNIGHT]),
};
const roots = Object.fromEntries(Object.entries(authorities).map(([name, {root}]) => [name, root]));

const responses = load('optional-jws-response.json');
roots.rsa = new X509Certificate(responses.testRootPem).raw;
const [, rsaToken] = open({content: Buffer.from(responses.nonceResponseDerBase64, 'base64')}, 0x30)
  .flatMap(node => elements(node.content));

const tokens = {rsa: rsaToken.raw};
const stated = {};
const records = {};
let serial = 0x200;
function token(name, by, genTime, bytes = operation, accuracyDerHex = undefined) {
  const item = issue(bytes, genTime, (serial++).toString(16).padStart(4, '0'), accuracyDerHex,
    {signer: authorities[by].signer});
  stated[name] = item;
  tokens[name] = Buffer.from(item.tokenDerBase64, 'base64');
}
const FORMAT = 'synthetic-token-renewal-record-v1';
const recordOf = (tokenName, rootName, format = FORMAT) => ({format,
  tokenDerBase64: tokens[tokenName].toString('base64'),
  rootCertificateDerBase64: roots[rootName].toString('base64')});
const record = (name, value) => {
  records[name] = Buffer.isBuffer(value) ? value :
    Buffer.from(typeof value === 'string' ? value : JSON.stringify(value), 'utf8');
};
// A renewal token of the second authority at the usual time over the named record.
const renewal = (name, by = 'second', genTime = '20271101000000Z', over = name, accuracy) =>
  token('renewal:' + name, by, genTime, records[over], accuracy);

token('first', 'first', '20261201120000Z');
token('rootEndsFirst', 'rootEndsFirst', '20261201120000Z');
token('signerEndsFirst', 'signerEndsFirst', '20261201120000Z');
token('tenSeconds', 'first', '20261201120000Z', operation, '300302010a');
token('beforeTheDeadline', 'first', '20261201235958.999999Z');
token('atTheDeadline', 'first', '20261201235959Z');
token('beforeItsCertificates', 'lateStart', '20261201120000Z');
token('another', 'first', '20261201130000Z');

for (const name of ['first', 'rootEndsFirst', 'signerEndsFirst', 'another'])
  record(name, recordOf(name, authorities[name] ? name : 'first'));
const usual = recordOf('first', 'first');
record('fromTheText', JSON.stringify({rootCertificateDerBase64: usual.rootCertificateDerBase64,
  tokenDerBase64: usual.tokenDerBase64, format: FORMAT}, null, 2));
record('signatureAlone', tokens.first.subarray(-4627));
record('withoutARoot', {format: FORMAT, tokenDerBase64: usual.tokenDerBase64});
record('anotherFormat', recordOf('first', 'first', 'synthetic-token-renewal-record-v2'));
record('repeatedName', JSON.stringify(usual).replace('"tokenDerBase64"',
  () => `"tokenDerBase64":"${tokens.another.toString('base64')}","tokenDerBase64"`));
record('otherRoot', recordOf('first', 'other'));
for (const name of ['first', 'another', 'fromTheText', 'signatureAlone', 'withoutARoot',
  'anotherFormat', 'repeatedName', 'otherRoot']) renewal(name);
token('renewal:operation', 'second', '20271101000000Z');
renewal('beforeTheEnd', 'second', '20271130235958.999999Z', 'first');
renewal('atTheEnd', 'second', '20271130235959Z', 'first');
renewal('oneSecond', 'second', '20271130235958Z', 'first', '3003020101');
renewal('twoSeconds', 'second', '20271130235958Z', 'first', '3003020102');
renewal('rootEndsFirst', 'second', '20271015000000Z');
renewal('signerEndsFirst', 'second', '20271015000000Z');
renewal('atTheFirstTime', 'early', '20261201115959Z', 'first');
renewal('beforeTheFirstTime', 'early', '20261201115958.999999Z', 'first');
renewal('beforeItsCertificates', 'second', '20270531235959.999999Z', 'first');
renewal('afterItsCertificates', 'short', '20270831235959.000001Z', 'first');
record('second', recordOf('renewal:first', 'second'));
renewal('second', 'third', '20281101000000Z');
renewal('secondTooLate', 'third', '20281130235959Z', 'second');

const NOT_TRUSTED = {trusted: ['first', 'second']};
const T = 'T00:00:00Z';
const later = '2028-06-01' + T;
const item = (id, expected, validationTime, chain, root, change = {}) => ({id, expected,
  validationTime, trusted: ['first', 'second', 'third'], root, chain: chain.map(link => {
    const [name, over] = [link].flat();
    return {token: name, ...(over && {record: over})};
  }), ...change});
const renewed = (id, expected, name, over = name, change = {}) => item(id, expected, later,
  ['first', ['renewal:' + name, over]], 'second', change);
const withRoot = (...names) => ({trusted: ['first', 'second', ...names]});

const vector = {
  scope: 'Synthetic chains of ML-DSA-87 RFC 3161 tokens. The first token covers the exact bytes of operation-evidence.json, and each later one covers a record with the token before it and its root certificate. A test signer issued the tokens and chose every genTime; no TSA took part. Every validation time is an input of the caller. The rules belong to this component.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  classicalDeadline: '2026-12-02T00:00:00Z',
  rules: {
    'no-token': 'There is at least one token.',
    'renewal-record': 'Each later token covers a renewal record that can be read.',
    'token-not-covered': 'The record holds the exact bytes of the token before.',
    'root-not-trusted': 'The root that is named for each token is a trust anchor of the caller.',
    'token-not-verified': 'Each token is an ML-DSA-87 token that verifies under its named root over the bytes that it covers.',
    'outside-its-certificates': 'Each token is from the validity period of its two certificates.',
    'after-the-deadline': 'The latest time of the first token is before the deadline.',
    'renewed-too-late': 'The latest time of a later token is before the end of both certificates of the token before.',
    'earlier-than-the-renewed-token': 'The latest time of a later token is not before the genTime of the token before.',
    'before-the-last-token': 'The validation time is not before the genTime of the last token.',
    'certificates-ended': 'The validation time is not after the end of either certificate of the last token.',
  },
  rootsDerBase64: Object.fromEntries(Object.entries(roots).map(([name, value]) => [name, value.toString('base64')])),
  recordsBase64: Object.fromEntries(Object.entries(records).map(([name, value]) => [name, value.toString('base64')])),
  tokens: Object.fromEntries(Object.entries(tokens).map(([name, value]) => [name,
    stated[name] ?? {tokenDerSha256: digest('sha256', value), tokenDerBase64: value.toString('base64')}])),
  cases: [
    item('validation-at-the-time-of-the-token', 'counts', '2026-12-01T12:00:00Z', ['first'], 'first'),
    item('validation-one-second-before-the-token', 'before-the-last-token', '2026-12-01T11:59:59Z', ['first'], 'first'),
    item('validation-within-the-accuracy-of-the-token', 'counts', '2026-12-01T12:00:05Z', ['tenSeconds'], 'first'),
    item('one-token-at-the-end', 'counts', '2027-12-01' + T, ['first'], 'first'),
    item('one-token-one-second-after-the-end', 'certificates-ended', '2027-12-01T00:00:01Z', ['first'], 'first'),
    item('root-ends-first', 'certificates-ended', '2027-10-01T00:00:01Z', ['rootEndsFirst'], 'rootEndsFirst', withRoot('rootEndsFirst')),
    item('signer-ends-first', 'certificates-ended', '2027-10-01T00:00:01Z', ['signerEndsFirst'], 'signerEndsFirst', withRoot('signerEndsFirst')),
    item('no-token', 'no-token', later, [], 'first'),
    renewed('two-tokens', 'counts', 'first'),
    renewed('two-tokens-at-the-end', 'counts', 'first', 'first', {validationTime: '2028-12-01' + T}),
    renewed('two-tokens-one-second-after-the-end', 'certificates-ended', 'first', 'first', {validationTime: '2028-12-01T00:00:01Z'}),
    item('three-tokens', 'counts', '2029-12-01' + T, ['first', ['renewal:first', 'first'], ['renewal:second', 'second']], 'third'),
    item('three-tokens-second-renewal-too-late', 'renewed-too-late', '2029-12-01' + T, ['first', ['renewal:first', 'first'], ['renewal:secondTooLate', 'second']], 'third'),
    renewed('renewal-one-microsecond-before-the-end', 'counts', 'beforeTheEnd', 'first'),
    renewed('renewal-at-the-end', 'renewed-too-late', 'atTheEnd', 'first'),
    renewed('renewal-with-one-second-of-accuracy', 'counts', 'oneSecond', 'first'),
    renewed('renewal-with-two-seconds-of-accuracy', 'renewed-too-late', 'twoSeconds', 'first'),
    item('renewal-after-the-root-ends', 'renewed-too-late', later, ['rootEndsFirst', ['renewal:rootEndsFirst', 'rootEndsFirst']], 'second', withRoot('rootEndsFirst')),
    item('renewal-after-the-signer-ends', 'renewed-too-late', later, ['signerEndsFirst', ['renewal:signerEndsFirst', 'signerEndsFirst']], 'second', withRoot('signerEndsFirst')),
    renewed('renewal-at-the-time-of-the-first-token', 'counts', 'atTheFirstTime', 'first', {root: 'early', ...withRoot('early')}),
    renewed('renewal-earlier-than-the-first-token', 'earlier-than-the-renewed-token', 'beforeTheFirstTime', 'first', {root: 'early', ...withRoot('early')}),
    renewed('renewal-before-its-own-certificates', 'outside-its-certificates', 'beforeItsCertificates', 'first'),
    renewed('renewal-after-its-own-certificates', 'outside-its-certificates', 'afterItsCertificates', 'first', {root: 'short', ...withRoot('short')}),
    item('first-one-microsecond-before-the-deadline', 'counts', '2027-06-01' + T, ['beforeTheDeadline'], 'first'),
    item('first-at-the-deadline', 'after-the-deadline', '2027-06-01' + T, ['atTheDeadline'], 'first'),
    item('first-before-its-own-certificates', 'outside-its-certificates', '2027-06-01' + T, ['beforeItsCertificates'], 'lateStart', withRoot('lateStart')),
    item('rsa-token-first', 'token-not-verified', '2026-12-03' + T, ['rsa'], 'rsa', withRoot('rsa')),
    renewed('renewal-from-the-text', 'counts', 'fromTheText'),
    renewed('another-token-in-the-record', 'token-not-covered', 'another'),
    item('middle-token-missing', 'token-not-covered', '2029-12-01' + T, ['first', ['renewal:second', 'second']], 'third'),
    renewed('renewal-of-the-operation-record', 'renewal-record', 'operation'),
    renewed('renewal-of-the-signature-alone', 'renewal-record', 'signatureAlone'),
    renewed('record-without-a-root', 'renewal-record', 'withoutARoot'),
    renewed('record-with-another-format', 'renewal-record', 'anotherFormat'),
    renewed('record-with-a-repeated-name', 'renewal-record', 'repeatedName'),
    item('tokens-in-the-wrong-order', 'renewal-record', later, ['renewal:first', ['first', 'operation']], 'first'),
    renewed('renewal-token-over-other-bytes', 'token-not-verified', 'another', 'first'),
    renewed('recorded-root-not-trusted', 'root-not-trusted', 'otherRoot'),
    renewed('last-root-not-trusted', 'root-not-trusted', 'first', 'first', {trusted: ['first']}),
    renewed('token-under-another-trusted-root', 'token-not-verified', 'otherRoot', 'otherRoot', withRoot('other')),
    renewed('last-token-under-another-trusted-root', 'token-not-verified', 'first', 'first', {root: 'other', ...withRoot('other')}),
    renewed('broken-renewal-while-the-first-still-holds', 'token-not-covered', 'another', 'another', {validationTime: '2027-11-15' + T}),
    item('first-alone-at-the-same-time', 'counts', '2027-11-15' + T, ['first'], 'first'),
  ],
};
writeFileSync(process.argv[2] ?? new URL('../vectors/timestamp-token-chain.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n');
