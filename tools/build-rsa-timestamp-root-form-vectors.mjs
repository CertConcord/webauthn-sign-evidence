// Builds vectors/rsa-timestamp-root-form.json: the form of the two certificates of an RSA
// timestamp response. Every case is a changed copy of a stored certificate or response in
// rsa-timestamp-response.json. No signature is made, so a rebuild yields the same bytes.
// An optional argument names another output file.
import {createHash} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {elements} from '../reference/fixed-timestamp-token.mjs';
import {TRUE, cat, changedCertificates, der, hex, octets, oid, parts, seq} from './changed-certificates.mjs';

const stored = JSON.parse(readFileSync(new URL('../vectors/rsa-timestamp-response.json', import.meta.url)));
const base64 = value => Buffer.from(value, 'base64');
const root = base64(stored.rootsDerBase64.root), signer = base64(stored.rootsDerBase64.signer);
const response = base64(stored.cases.find(({id}) => id === 'stored-response').responseDerBase64);
const NULL = hex('0500'), RSA = '2a864886f70d0101';
const algorithm = (last, ...parameters) => seq(oid(RSA + last), ...parameters);
const algorithms = place => ({
  [`another-${place}-algorithm`]: algorithm('0c', NULL),
  [`another-${place}-algorithm-one-smaller`]: algorithm('0a', NULL),
  [`${place}-algorithm-without-null`]: algorithm('0b'),
  [`${place}-algorithm-with-an-empty-sequence`]: algorithm('0b', hex('3000')),
  [`${place}-algorithm-with-two-nulls`]: algorithm('0b', NULL, NULL),
});
const changed = (certificate, label) => changedCertificates(certificate, {
  label, otherAlgorithm: algorithm('0c', NULL), outerAlgorithms: algorithms('outer'),
  innerAlgorithms: algorithms('inner'), serialNumber: {id: 'another-serial-number', value: hex('02021003')},
});
const ofRoot = changed(root, 'CertConcord Synthetic TSA Root');
const {roots, field, fields, constraints, usage, keyAlgorithm, key, retag, both, extensions, unknown,
  publicKey, startPart} = ofRoot;

startPart('ca-certificate');
field('no-extensions', 'ca-certificate', 7);

// The key of the root: an RSAPublicKey with two positive integers.
startPart('signed-fields');
const [modulus, exponent] = parts(elements(elements(key)[0].content.subarray(1))[0].content);
const value = elements(modulus)[0].content;
const rsa = (id, expected, ...list) => publicKey(id, expected, algorithm('01', NULL), der(3, hex('00'), ...list));
publicKey('algorithm-without-null', 'form', algorithm('01'), key);
publicKey('algorithm-one-larger', 'form', algorithm('02', NULL), key);
publicKey('algorithm-one-smaller', 'form', algorithm('00', NULL), key);
publicKey('algorithm-with-two-nulls', 'form', algorithm('01', NULL, NULL), key);
publicKey('with-a-third-element', 'form', keyAlgorithm, key, NULL);
both('key-numbers', [0x31, 0x2f], (id, tag) => rsa(id.slice(4), 'form', der(tag, modulus, exponent)));
rsa('followed-by-an-element', 'form', seq(modulus, exponent), NULL);
rsa('without-numbers', 'form', seq());
rsa('with-one-number', 'form', seq(modulus));
rsa('with-three-numbers', 'form', seq(modulus, exponent, exponent));
both('key-modulus', [0x03, 0x01], (id, tag) => rsa(id.slice(4), 'form', seq(retag(modulus, tag), exponent)));
both('key-exponent', [0x03, 0x01], (id, tag) => rsa(id.slice(4), 'form', seq(modulus, retag(exponent, tag))));
rsa('modulus-not-minimal', 'form', seq(der(2, hex('00'), value), exponent));
rsa('modulus-negative', 'form', seq(der(2, value.subarray(1)), exponent));
rsa('modulus-zero', 'form', seq(hex('020100'), exponent));
rsa('exponent-not-minimal', 'form', seq(modulus, hex('020400010001')));
rsa('exponent-negative', 'form', seq(modulus, hex('0201ff')));
rsa('exponent-zero', 'form', seq(modulus, hex('020100')));
rsa('exponent-without-content', 'form', seq(modulus, hex('0200')));
rsa('exponent-one', 'root-signature', seq(modulus, hex('020101')));
rsa('exponent-three', 'root-signature', seq(modulus, hex('020103')));
rsa('modulus-one', 'root-signature', seq(hex('020101'), exponent));
const [otherSigned] = elements(elements(base64(stored.rootsDerBase64.otherRoot))[0].content);
const [, otherKey] = elements(elements(otherSigned.content)[6].content);
rsa('modulus-of-another-root', 'root-signature', otherKey.content.subarray(1));

// The two key identifier extensions, which the stored certificates have.
startPart('extensions');
unknown('issuer-alternative-name', 'form', oid('551d12'), octets(seq(hex('820161'))));
const [ski, aki] = parts(elements(elements(fields[7])[0].content)[0].content);
const identifier = elements(elements(elements(ski)[0].content)[1].content)[0].content;
const other = at => Buffer.from(identifier.map((byte, index) => index === at ? byte ^ 1 : byte));
const subjectKey = (id, expected, ...content) => extensions('subject-key-identifier-' + id, expected,
  seq(oid('551d0e'), octets(...content)), aki, constraints, usage);
extensions('subject-key-identifier-critical', 'form',
  seq(oid('551d0e'), TRUE, octets(octets(identifier))), aki, constraints, usage);
subjectKey('with-another-first-byte', 'key-identifiers', octets(other(0)));
subjectKey('with-another-last-byte', 'key-identifiers', octets(other(identifier.length - 1)));
subjectKey('one-byte-longer', 'key-identifiers', octets(identifier, hex('00')));
subjectKey('one-byte-shorter', 'key-identifiers', octets(identifier.subarray(0, -1)));
subjectKey('of-one-byte', 'key-identifiers', octets(hex('01')));
subjectKey('empty', 'form', octets());
subjectKey('without-a-value', 'form');
subjectKey('with-two-values', 'form', octets(identifier), octets(identifier));
both('subject-key-identifier', [0x05, 0x03], (id, tag) => subjectKey(id.slice(23), 'form', der(tag, identifier)));
extensions('subject-key-identifier-twice', 'form', ski, ski, aki, constraints, usage);
extensions('without-key-identifiers', 'read', constraints, usage);
extensions('without-a-subject-key-identifier', 'read', aki, constraints, usage);
extensions('without-an-authority-key-identifier', 'read', ski, constraints, usage);
const authorityKey = (id, expected, ...content) => extensions('authority-key-identifier-' + id, expected,
  ski, seq(oid('551d23'), octets(...content)), constraints, usage);
const held = der(0x80, identifier);
extensions('authority-key-identifier-critical', 'form', ski,
  seq(oid('551d23'), TRUE, octets(seq(held))), constraints, usage);
// The caller has configured the root, so it is not asked which key has signed it.
authorityKey('of-another-key', 'read', seq(der(0x80, hex('01'))));
authorityKey('empty', 'form', seq(der(0x80)));
authorityKey('without-an-identifier', 'form', seq());
authorityKey('without-a-list', 'form');
authorityKey('with-two-lists', 'form', seq(held), seq(held));
authorityKey('with-two-identifiers', 'form', seq(held, held));
authorityKey('with-an-issuer-and-a-serial-number', 'form',
  seq(held, der(0xa1, der(0xa4, fields[3])), hex('82021001')));
authorityKey('constructed', 'form', seq(der(0xa0, identifier)));
both('authority-key-identifier', [0x81, 0x7f], (id, tag) => authorityKey(id.slice(25), 'form', seq(der(tag, identifier))));
both('authority-key-identifier-list', [0x31, 0x2f], (id, tag) => authorityKey(id.slice(25), 'form', der(tag, held)));
extensions('authority-key-identifier-twice', 'form', ski, aki, aki, constraints, usage);

// The signature of the root covers the identifiers of the signer, so the pairs are compared alone.
const ofSigner = changed(signer, 'CertConcord Synthetic TSA');
const own = parts(elements(elements(ofSigner.fields[7])[0].content)[0].content);
const rest = own.slice(0, 3), [mySki, myAki] = own.slice(3);
const names = octet => seq(oid('551d0e'), octets(octets(octet)));
const namesIssuer = octet => seq(oid('551d23'), octets(seq(der(0x80, octet))));
function changesWith({roots: list, extensions: add}, extensionList) {
  add('pair', 'read', ...extensionList);
  return list.pop().changes;
}
const pairs = [
  ['both-have-the-same', 'read', [...rest, mySki, myAki], [ski, aki, constraints, usage]],
  ['both-have-another-common-one', 'read', [...rest, namesIssuer(hex('0102'))],
    [names(hex('0102')), constraints, usage]],
  ['both-have-one-and-they-differ', 'key-identifiers', [...rest, mySki, namesIssuer(hex('0102'))],
    [ski, aki, constraints, usage]],
  ['one-is-the-start-of-the-other', 'key-identifiers',
    [...rest, namesIssuer(identifier.subarray(0, 19))], [ski, constraints, usage]],
  ['only-the-signer-has-one', 'read', [...rest, mySki, myAki], [constraints, usage]],
  ['only-the-root-has-one', 'read', [...rest, mySki], [ski, aki, constraints, usage]],
  ['neither-has-one', 'read', rest, [constraints, usage]],
  // The identifier of the signer itself is not the one that counts.
  ['the-signer-has-only-its-own', 'read', [...rest, names(identifier)],
    [names(hex('0102')), constraints, usage]],
].map(([id, expected, signerList, rootList]) => ({id, signerChanges: changesWith(ofSigner, signerList),
  rootChanges: changesWith(ofRoot, rootList), expected}));

// The two places of the certificate in the response that the signature of the root leaves open.
const start = response.indexOf(signer);
const outerAt = signer.length - ofSigner.signature.length - ofSigner.outer.length;
const responses = [
  ['certificate-with-another-outer-algorithm', outerAt + 12, '0c'],
  ['certificate-with-another-outer-algorithm-one-smaller', outerAt + 12, '0a'],
  ['certificate-with-an-unused-signature-bit', outerAt + ofSigner.outer.length + 4, '01'],
].map(([id, at, insertHex]) =>
  ({id, changes: [{at: start + at, remove: 1, insertHex}], expected: 'one-certificate'}));

const result = ({expected, ...item}) => expected === 'read' ? {...item, expected} :
  {...item, expected: 'certificate-chain', condition: expected};
const digest = bytes => createHash('sha256').update(bytes).digest('hex');
const vector = {
  scope: 'The form of the two certificates of an RSA timestamp response, and what holds between them. A case in roots reads the case stored-response of rsa-timestamp-response.json under a changed copy of its root, and a case in responses reads a changed copy of that response under the root itself. A case in pairs changes both certificates and compares only their key identifiers, because the signature of the root covers the certificate of the signer. The condition of a refused case is the one that fails. No TSA took part.',
  issuedByTsa: false,
  signaturesMadeForThisVector: false,
  rules: {
    'certificate-chain': 'Both certificates have the form of the draft, and the root has issued the certificate in the token.',
  },
  conditions: {
    'one-certificate': 'The bytes are one certificate with the outer signature algorithm of the draft and without unused signature bits.',
    'signed-fields': 'The signed fields are those of the draft, with an RSA key of two positive integers.',
    'names-of-the-certificate': 'The issuer and the subject have the form of the draft.',
    'validity-period': 'The validity period has two times in the form of RFC 5280.',
    extensions: 'The extensions have the form of the draft, of those under 2.5.29 there are only the five that it allows, and none is critical that the readers do not process.',
    'ca-certificate': 'The root is a CA certificate.',
    'certificate-signing': 'The key usage of the root, if there is one, allows certificate signing.',
    'same-name': 'The subject of the root is the issuer of the certificate in the token, byte for byte.',
    'key-identifiers': 'If the certificate in the token has an authority key identifier and the root a subject key identifier, they are the same.',
    'root-signature': 'The key of the root verifies the signature of the certificate in the token.',
  },
  rootSha256: digest(root),
  signerSha256: digest(signer),
  responseSha256: digest(response),
  roots: roots.map(result),
  pairs: pairs.map(result),
  responses: responses.map(result),
};
writeFileSync(process.argv[2] ?? new URL('../vectors/rsa-timestamp-root-form.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
