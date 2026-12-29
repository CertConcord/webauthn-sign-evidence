// Builds vectors/timestamp-revocation-keys.json: which key a fact about a revoked TSA certificate is
// about. The tokens and records are those of merged vectors, and each certificate of a fact is a copy of a
// certificate there with another public key field, which can hold the same key. The caller answers for the facts, so the signature of such a
// copy is not checked and does not fit. No key and no signature is made, and a rebuild yields the same
// bytes. An optional argument names another output file.
import {readFileSync, writeFileSync} from 'node:fs';
import {elements, integer} from '../reference/fixed-timestamp-token.mjs';
import {cat, der, hex, oid, parts, seq} from './changed-certificates.mjs';

const REVOKED = 'timestamp-certificate-revoked.json', LOG = 'log-key-end-rule-pairs.json';
const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url)));
const stored = {[REVOKED]: load(REVOKED), [LOG]: load(LOG)};
const certificateOf = (vector, name) => Buffer.from(stored[vector].certificatesDerBase64[name], 'base64');
const certificates = {};
const inside = bytes => parts(elements(bytes)[0].content);

// A copy with another public key field: its two outer lengths and one place in the key change.
function copy(name, vector, of, key) {
  const bytes = certificateOf(vector, of), [signed, ...rest] = inside(bytes), fields = inside(signed);
  const at = bytes.indexOf(fields[6]), old = fields[6];
  fields[6] = key;
  const changed = seq(seq(...fields), ...rest);
  const headers = changed.subarray(0, changed.indexOf(fields[0])), before = bytes.indexOf(inside(signed)[0]);
  const shorter = Math.min(old.length, key.length);
  let same = 0, end = 0;
  while (same < shorter && old[same] === key[same]) same++;
  while (end < shorter - same && old.at(-1 - end) === key.at(-1 - end)) end++;
  certificates[name] = {vector, of, changes: [
    ...(headers.equals(bytes.subarray(0, before)) ? [] : [{at: 0, remove: before, insertHex: headers.toString('hex')}]),
    {at: at + same, remove: old.length - same - end, insertHex: key.subarray(same, key.length - end).toString('hex')}]};
}

const bits = (value, unused = '00') => der(3, hex(unused), value);
const flipped = value => cat(value.subarray(0, -1), Buffer.from([value.at(-1) ^ 1]));
const ML_DSA_65 = seq(oid('608648016503040312')), ML_DSA_87 = seq(oid('608648016503040313')), PRE_HASH = seq(oid('608648016503040322'));
const RSA = '2a864886f70d010101', PSS = seq(oid('2a864886f70d01010a')), UNKNOWN = seq(oid('2a0304'));
const P256 = seq(oid('2a8648ce3d0201'), oid('2a8648ce3d030107'));
// The generator of P-256, which is on the curve, and the same x with the next y, which is not.
const GENERATOR = '046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c2964fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5';

const SAME = 'same', OTHER = 'other', FORM = 'form';
const mlDsa = key => [
  ['ml-dsa-65-identifier', SAME, seq(ML_DSA_65, bits(key))],
  ['ml-dsa-65-identifier-last-bit-changed', OTHER, seq(ML_DSA_65, bits(flipped(key)))],
  ['pre-hash-identifier', SAME, seq(PRE_HASH, bits(key))],
  ['pre-hash-identifier-last-bit-changed', OTHER, seq(PRE_HASH, bits(flipped(key)))],
  ['null-parameters', SAME, seq(seq(oid('608648016503040313'), hex('0500')), bits(key))],
  ['unknown-identifier', SAME, seq(UNKNOWN, bits(key))],
  ['unknown-identifier-null-parameters', SAME, seq(seq(oid('2a0304'), hex('0500')), bits(key))],
  ['unknown-identifier-seven-unused-bits', OTHER, seq(UNKNOWN, bits(key, '07'))],
  ['unknown-identifier-eight-unused-bits', FORM, seq(UNKNOWN, bits(key, '08'))],
  ['identifier-starting-with-80', FORM, seq(seq(oid('8001')), bits(key))],
  ['identifier-without-an-end', FORM, seq(seq(oid('2a03ff')), bits(key))],
  ['unknown-identifier-parameters-with-a-long-tag', FORM, seq(seq(oid('2a0304'), hex('9f1f0100')), bits(key))],
  ['sequence-as-parameters', SAME, seq(seq(oid('608648016503040313'), hex('3000')), bits(key))],
  ['octet-string-as-identifier', FORM, seq(seq(der(4, hex('2a03'))), bits(key))],
  ['unknown-identifier-two-parameters', FORM, seq(seq(oid('2a0304'), hex('0500'), hex('0500')), bits(key))],
  ['last-bit-changed', OTHER, seq(ML_DSA_87, bits(flipped(key)))],
  ['one-byte-shorter', FORM, seq(ML_DSA_87, bits(key.subarray(0, -1)))],
  ['one-byte-longer', FORM, seq(ML_DSA_87, bits(cat(key, hex('00'))))],
  ['without-bits', FORM, seq(ML_DSA_87, bits(hex('')))],
  ['one-unused-bit', FORM, seq(ML_DSA_87, bits(key, '01'))],
  ['part-of-a-composite-key', OTHER, seq(UNKNOWN, bits(cat(key, Buffer.alloc(32, 7))))],
  ['ec-key', OTHER, seq(P256, bits(hex(GENERATOR)))],
  ['ec-key-not-on-its-curve', OTHER, seq(P256, bits(flipped(hex(GENERATOR))))],
  ['unknown-algorithm', OTHER, seq(UNKNOWN, bits(hex('0102')))],
];
function rsa(key) {
  const [modulus, exponent] = inside(key), NULL = seq(oid(RSA), hex('0500')), n = elements(modulus)[0].content;
  const number = value => der(2, hex(value));
  const smaller = der(2, cat(n.subarray(0, -1), Buffer.from([n.at(-1) - 2])));
  if (integer(elements(modulus)[0]) - integer(elements(smaller)[0]) !== 2n) throw new Error('Not two smaller');
  const of = (...numbers) => bits(seq(...numbers));
  return [
    ['without-null', SAME, seq(seq(oid(RSA)), bits(key))],
    ['pss-identifier', SAME, seq(PSS, bits(key))],
    ['pss-identifier-with-parameters', SAME, seq(seq(oid('2a864886f70d01010a'), hex('3000')), bits(key))],
    ['exponent-one', SAME, seq(NULL, of(modulus, number('01')))],
    ['exponent-three', SAME, seq(NULL, of(modulus, number('03')))],
    ['exponent-four', SAME, seq(NULL, of(modulus, number('04')))],
    ['exponent-equal-to-the-modulus', SAME, seq(NULL, of(modulus, modulus))],
    ['pss-identifier-exponent-three', SAME, seq(PSS, of(modulus, number('03')))],
    ['modulus-two-smaller', OTHER, seq(NULL, of(smaller, exponent))],
    ['pss-identifier-modulus-two-smaller', OTHER, seq(PSS, of(smaller, exponent))],
    ['unknown-identifier', SAME, seq(UNKNOWN, bits(key))],
    ['unknown-identifier-exponent-three', OTHER, seq(UNKNOWN, of(modulus, number('03')))],
    ['one-number', FORM, seq(NULL, of(modulus))],
    ['three-numbers', FORM, seq(NULL, of(modulus, exponent, exponent))],
    ['modulus-zero', FORM, seq(NULL, of(number('00'), exponent))],
    ['modulus-negative', FORM, seq(NULL, of(der(2, n.subarray(1)), exponent))],
    ['modulus-not-minimal', FORM, seq(NULL, of(der(2, hex('00'), n), exponent))],
    ['modulus-in-an-octet-string', FORM, seq(NULL, of(der(4, n), exponent))],
    ['exponent-zero', FORM, seq(NULL, of(modulus, number('00')))],
    ['exponent-negative', FORM, seq(NULL, of(modulus, number('ff')))],
    ['exponent-not-minimal', FORM, seq(NULL, of(modulus, number('0003')))],
    ['numbers-in-a-set', FORM, seq(NULL, bits(der(0x31, modulus, exponent)))],
    ['element-after-the-numbers', FORM, seq(NULL, bits(cat(key, hex('0500'))))],
    ['without-bits', FORM, seq(NULL, bits(hex('')))],
    ['one-unused-bit', FORM, seq(NULL, bits(key, '01'))],
    ['pss-identifier-one-number', FORM, seq(PSS, of(modulus))],
  ];
}
const keyBits = (vector, name) => elements(inside(inside(inside(certificateOf(vector, name))[0])[6])[1])[0].content.subarray(1);

const NOT_RENEWED = 'not-renewed-before-revocation', WRONG_FORM = 'revocation-form', SUPERSEDED = 4;
const JANUARY = '2027-01-01T00:00:00Z', AUGUST = '2027-08-15T00:00:00Z', AT = '2027-09-01T00:00:00Z', LATER = '2027-10-01T00:00:00Z';
const BEFORE_THE_RENEWAL = '2027-02-01T00:00:00Z';
const evidence = (record, token, trusted = ['root']) => ({record, chain: [{token}], root: 'root', trusted});
const fact = (certificate, revokedAt, reason) => [{certificate, revokedAt, ...(reason !== undefined && {reason})}];

// The two callers with the certificates of their own token, and with those of the other one.
const chains = [], firstToken = [];
const callers = {
  'ml-dsa-87-': [chains, {validationTime: AT, evidence: evidence('operation', 'operation')}, NOT_RENEWED],
  'rsa-': [firstToken, {validationTime: BEFORE_THE_RENEWAL}, 'no-renewal'],
};
for (const [prefix, of, keys] of [['ml-dsa-87-', 'first', mlDsa(keyBits(REVOKED, 'first'))], ['rsa-', 'rsa', rsa(keyBits(REVOKED, 'rsa'))]])
  for (const [id, kind, key] of keys) {
    const name = prefix + id;
    copy(name, REVOKED, of, key);
    for (const [own, [list, input, revoked]] of Object.entries(callers)) {
      const without = kind === FORM ? WRONG_FORM : 'counts';
      list.push({id: name, ...input, revocations: fact(name, JANUARY), expected: kind === SAME && own === prefix ? revoked : without});
      if (own === prefix)
        list.push({id: name + '-superseded', ...input, revocations: fact(name, JANUARY, SUPERSEDED), expected: without});
    }
  }
// The limit is after the validation time, so the fact does not apply yet. Its form is checked all the same.
for (const [prefix, id, expected] of [['ml-dsa-87-', 'one-byte-shorter', WRONG_FORM], ['ml-dsa-87-', 'ml-dsa-65-identifier', 'counts'],
  ['rsa-', 'one-number', WRONG_FORM], ['rsa-', 'pss-identifier', 'counts']]) {
  const [list, input] = callers[prefix];
  list.push({id: prefix + id + '-after-the-validation-time', ...input, revocations: fact(prefix + id, LATER), expected});
}
// The key of the token under another identifier or exponent. The stored renewals are of 2027-06-01T00:00:01Z
// and, for the RSA token, of 2027-01-10T00:00:01Z.
const renewed = {
  'ml-dsa-87-ml-dsa-65-identifier': [chains, {validationTime: AT, evidence: {...evidence('operation', 'operation'),
    chain: [{token: 'operation'}, {token: 'renewed', record: 'renewed'}]}}, '2027-07-01T00:00:00Z', '2027-03-01T00:00:00Z', NOT_RENEWED],
  'rsa-exponent-three': [firstToken, {validationTime: BEFORE_THE_RENEWAL, evidence: evidence('snapshotAndRoot', 'rsaRenewed')},
    '2027-01-20T00:00:00Z', '2027-01-05T00:00:00Z', 'after-the-deadline'],
};
for (const [name, [list, input, later, earlier, tooLate]] of Object.entries(renewed))
  list.push({id: name + '-renewed-before-revocation', ...input, revocations: fact(name, later), expected: 'counts'},
    {id: name + '-renewed-after-revocation', ...input, revocations: fact(name, earlier), expected: tooLate});
// The fact with another key has no effect alone.
for (const [prefix, other, wrong] of [['ml-dsa-87-', 'last-bit-changed', 'one-byte-shorter'], ['rsa-', 'modulus-two-smaller', 'one-number']]) {
  const [list, input] = callers[prefix], pair = [...fact(prefix + other, JANUARY), ...fact(prefix + wrong, JANUARY)];
  list.push({id: 'before-a-fact-of-a-wrong-form', ...input, revocations: pair, expected: WRONG_FORM},
    {id: 'after-a-fact-of-a-wrong-form', ...input, revocations: [...pair].reverse(), expected: WRONG_FORM});
}

const checkpoint = (id, name, previous, current) => ({id, validationTime: AT, previous: evidence('previousCheckpoint', 'previousCheckpoint'),
  current: evidence('currentCheckpoint', 'currentCheckpoint'), revocations: fact('ml-dsa-87-' + name, JANUARY), expected: {previous, current}});
const checkpoints = [
  checkpoint('same-key-of-one-token', 'ml-dsa-65-identifier', NOT_RENEWED, 'counts'),
  checkpoint('another-key', 'last-bit-changed', 'counts', 'counts'),
  checkpoint('key-not-read', 'one-byte-shorter', WRONG_FORM, WRONG_FORM),
];

const ofLog = Object.fromEntries(mlDsa(keyBits(LOG, 'a')).map(([id, , key]) => [id, key]));
const keyEnd = [];
for (const [id, name, expected, validationTime = AT] of [
  ['same-key', 'ml-dsa-65-identifier', 'token-chain ' + NOT_RENEWED], ['another-key', 'last-bit-changed', 'counts'],
  ['key-not-read', 'one-byte-shorter', 'token-chain ' + WRONG_FORM],
  // Until the end of trust the caller does not read the facts.
  ['key-not-read-until-the-end-of-trust', 'one-byte-shorter', 'counts', '2027-06-01T00:00:00Z']]) {
  copy('log-' + name, LOG, 'a', ofLog[name]);
  keyEnd.push({id, log: 'ordinary', validationTime, evidence: evidence('everyCheckpoint', 'normal', ['root', 'other']),
    revocations: fact('log-' + name, AUGUST), expected});
}

const vector = {
  scope: 'Which key a fact about a revoked TSA certificate is about. The RSA token is that of later-timestamp.json. The other tokens, the records and the roots are those of two earlier vectors. Each certificate of a fact is a copy of a certificate there with another public key field, which can hold the same key, and its signature does not fit; the caller answers for the facts, so no reader checks it. No key and no signature was made, no certificate was revoked, and no TSA took part. The rules belong to this component.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  signaturesMadeForThisVector: false,
  rules: {
    [WRONG_FORM]: 'The facts have the form of the revoked certificate vector. The algorithm of a key is an object identifier in DER and at most one element with a tag of one byte, and the bit string has at most seven unused bits. A key with the identifier of ML-DSA-87 has 2592 bytes, and one with rsaEncryption or id-RSASSA-PSS is a sequence of exactly two positive integers in the shortest form.',
    [NOT_RENEWED]: 'The rule of the revoked certificate vector. The key of the fact is that of the token if the bits of the two keys are equal, or if both have rsaEncryption or id-RSASSA-PSS and the same modulus.',
    'no-renewal': 'The rule of the validation time vector for the RSA token, with the same comparison of keys.',
    'after-the-deadline': 'The rule of the token chain vector. For the RSA token, the limit of a fact with its key is one more deadline of its renewal.',
  },
  certificates,
  chains,
  firstToken,
  checkpoints,
  keyEnd,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/timestamp-revocation-keys.json', import.meta.url), JSON.stringify(vector, null, 1) + '\n');
