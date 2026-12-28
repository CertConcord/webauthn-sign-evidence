// Builds vectors/rsa-timestamp-key-exponent.json: the public exponent in the two certificates of an RSA
// timestamp response. Every case is a stored certificate or response, or a changed copy of one, from
// rsa-timestamp-response.json. No private key is used: under the exponent 1 a signature is its own padded
// digest, which anyone can compute. A rebuild yields the same bytes. An optional argument names another
// output file.
import {createHash} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {elements, integer} from '../reference/fixed-timestamp-token.mjs';
import {changedCertificates, der, hex, parts, seq} from './changed-certificates.mjs';

const stored = JSON.parse(readFileSync(new URL('../vectors/rsa-timestamp-response.json', import.meta.url)));
const base64 = value => Buffer.from(value, 'base64');
const root = base64(stored.rootsDerBase64.root), signer = base64(stored.rootsDerBase64.signer);
const response = base64(stored.cases.find(({id}) => id === 'stored-response').responseDerBase64);
const digest = (bytes, algorithm = 'sha256') => createHash(algorithm).update(bytes).digest('hex');
const inside = bytes => parts(elements(bytes)[0].content);

function number(value) {
  const text = value.toString(16), even = text.length % 2 ? '0' + text : text;
  return der(2, hex((even[0] >= '8' ? '00' : '') + even));
}
const modulusOf = key => inside(elements(key)[0].content.subarray(1))[0];
const keyWith = (modulus, exponent) => der(3, hex('00'), seq(modulus, number(exponent)));

// Both sides of each limit, and even numbers. The modulus is odd, so two below it is the largest exponent.
function certificates(certificate) {
  const {roots, publicKey, keyAlgorithm, key} = changedCertificates(certificate, {label: 'a label of this length',
    otherAlgorithm: seq(), outerAlgorithms: {}, innerAlgorithms: {}, serialNumber: {id: 'serial-number', value: hex('020101')}});
  const modulus = modulusOf(key), n = integer(elements(modulus)[0]);
  roots.length = 0;
  for (const [id, exponent, expected] of [['one', 1n, 'form'], ['two', 2n, 'form'], ['three', 3n, 'read'], ['four', 4n, 'form'],
    ['65536', 65536n, 'form'], ['65537', 65537n, 'read'], ['two-below-the-modulus', n - 2n, 'read'],
    ['one-below-the-modulus', n - 1n, 'form'], ['the-modulus', n, 'form'], ['two-above-the-modulus', n + 2n, 'form']])
    publicKey(id, expected, keyAlgorithm, keyWith(modulus, exponent));
  return roots.map(({id, changes, expected}) => ({id: id.slice(4), changes,
    expected: expected === 'read' ? 'read' : 'certificate-chain', ...(expected !== 'read' && {condition: 'signed-fields'})}));
}

// RFC 8017 section 9.2: the padded SHA-256 digest for a key of 2048 bits.
const padded = message => Buffer.concat([hex('0001'), Buffer.alloc(202, 0xff), hex('00'),
  hex('3031300d060960864801650304020105000420'), hex(digest(message))]);
function withExponentOne(certificate, signatureOf) {
  const [signed, algorithm, signature] = inside(certificate), fields = inside(signed), [keyAlgorithm, key] = inside(fields[6]);
  fields[6] = seq(keyAlgorithm, keyWith(modulusOf(key), 1n));
  const changed = seq(...fields);
  return seq(changed, algorithm, signatureOf ? der(3, hex('00'), signatureOf(changed)) : signature);
}
function forged() {
  const certificate = withExponentOne(signer, padded);
  const [info, token] = inside(response), [type, wrapped] = inside(token), signed = inside(elements(wrapped)[0].content);
  signed[3] = der(0xa0, certificate);
  const signerInfo = inside(elements(signed[4])[0].content);
  // The signed attributes name the certificate by its SHA-1 value.
  const attributes = signerInfo[3].toString('hex').split(digest(signer, 'sha1'));
  signerInfo[3] = hex(attributes.join(digest(certificate, 'sha1')));
  const signedBytes = Buffer.from(signerInfo[3]);
  signedBytes[0] = 0x31;
  signerInfo[5] = der(4, padded(signedBytes));
  signed[4] = der(0x31, seq(...signerInfo));
  return {responseDerBase64: seq(info, seq(type, der(0xa0, seq(...signed)))).toString('base64'),
    rootDerBase64: withExponentOne(root).toString('base64')};
}

const vector = {
  scope: 'The public exponent of the RSA keys in the two certificates of an RSA timestamp response. A case in roots or signers is the stored certificate with the exponent 65537 or a changed copy of it, and asks only whether it has the form of the draft. A case in responses reads a whole response. In the forged response both certificates have the exponent 1 and are changed copies of the stored ones, and the two signatures that a reader verifies are padded digests, computed from public data without a private key. No TSA took part.',
  issuedByTsa: false,
  signaturesMadeForThisVector: false,
  rules: {'certificate-chain': 'Both certificates have the form of the draft, and the root has issued the certificate in the token.'},
  conditions: {'signed-fields': 'The signed fields are those of the draft. The exponent of the RSA key is odd, at least 3 and below the modulus.'},
  // The condition that an earlier vector states for three cases. Its bytes and its results do not change.
  superseded: ['key-exponent-one', 'key-modulus-one', 'key-with-another-last-byte'].map(id => ({vector: 'rsa-timestamp-root-form.json', group: 'roots', id,
    member: 'condition', stated: 'root-signature', expected: 'signed-fields'})),
  rootSha256: digest(root),
  signerSha256: digest(signer),
  roots: certificates(root),
  signers: certificates(signer),
  responses: [
    {id: 'stored', responseDerBase64: response.toString('base64'), rootDerBase64: root.toString('base64'), expected: 'read'},
    {id: 'forged-under-exponent-one', ...forged(), expected: 'certificate-chain', condition: 'signed-fields'},
  ],
};
writeFileSync(process.argv[2] ?? new URL('../vectors/rsa-timestamp-key-exponent.json', import.meta.url), JSON.stringify(vector, null, 1) + '\n');
