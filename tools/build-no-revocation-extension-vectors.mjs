// Builds vectors/timestamp-certificate-no-revocation-extension.json: the noRevAvail extension of
// RFC 9608 in the certificate that signs a timestamp token and in an RSA root. The ML-DSA-87 tokens
// and certificates are signed with keys that exist only in memory, so a rebuild yields new, equally
// valid ones. The RSA roots are changed copies of the stored one and need no signature. An optional
// argument names another output file.
import {sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {elements} from '../reference/fixed-timestamp-token.mjs';
import {TRUE, der, hex, octets, oid, parts, seq} from './changed-certificates.mjs';
import {issue, newRoot, newSigner, utcTime} from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const base64 = value => value.toString('base64');
const NULL = octets(hex('0500'));
const extensions = {
  'not-critical': seq(oid('551d38'), NULL),
  critical: seq(oid('551d38'), TRUE, NULL),
  // 2.999.3 is in the arc reserved for examples. Only the identifier differs.
  'of-another-arc': seq(oid('883703'), NULL),
};
// The certificate with one more extension after its own. signature gives its new signature.
function withExtension(certificate, extension, signature) {
  const [signed, algorithm, old] = parts(elements(certificate)[0].content);
  const fields = parts(elements(signed)[0].content);
  const list = parts(elements(elements(fields.at(-1))[0].content)[0].content);
  const changed = seq(...fields.slice(0, -1), der(0xa3, seq(...list, extension)));
  return seq(changed, algorithm, signature?.(changed) ?? old);
}

const validity = [utcTime('261101000000Z'), utcTime('271201000000Z')];
const authority = newRoot({validity});
const signed = bytes => der(3, hex('00'), sign(null, bytes, authority.key.privateKey));
const rsaRoot = Buffer.from(JSON.parse(read('rsa-timestamp-response.json')).rootsDerBase64.root, 'base64');
const roots = {root: authority.certificate}, tokens = {}, cases = [];
for (const [index, [name, extension]] of Object.entries(extensions).entries()) {
  const signer = newSigner({issuer: authority, serial: (0x6200 + index).toString(16), validity});
  tokens[name] = issue(read('operation-evidence.json'), '20261130000000Z', (0x0a01 + index).toString(16).padStart(4, '0'),
    undefined, {signer: {...signer, certificate: withExtension(signer.certificate, extension, signed)}});
  cases.push({id: 'signer-' + name, token: name, root: 'root',
    expected: name === 'of-another-arc' ? 'read' : 'signer-form'});
}
for (const [name, extension] of Object.entries(extensions)) {
  roots['rsa-' + name] = withExtension(rsaRoot, extension);
  cases.push({id: 'rsa-root-' + name, rsaRoot: 'rsa-' + name,
    expected: name === 'of-another-arc' ? 'read' : 'certificate-chain'});
}
const vector = {
  scope: 'The noRevAvail extension of RFC 9608 in the certificate of a timestamp signer or in an RSA root. The ML-DSA-87 tokens over the operation record have valid signatures. The RSA roots are changed copies of the root of rsa-timestamp-response.json, for its case stored-response. A test signer issued the tokens and chose every time; no TSA took part.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  rules: {
    'signer-form': 'The certificate in the token has no other extension under 2.5.29 than the three that the draft allows.',
    'certificate-chain': 'The RSA root has no other extension under 2.5.29 than the five that the draft allows.',
  },
  rootsDerBase64: Object.fromEntries(Object.entries(roots).map(([name, value]) => [name, base64(value)])),
  tokens,
  cases,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/timestamp-certificate-no-revocation-extension.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
