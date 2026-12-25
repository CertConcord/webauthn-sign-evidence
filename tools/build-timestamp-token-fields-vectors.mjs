// Builds vectors/timestamp-token-fields.json: ML-DSA-87 timestamp tokens with optional
// fields, other certificates or another hash algorithm. A test signer issues every token
// with keys in memory that are never written, so a rebuild yields new tokens. An optional
// argument names another output file.
import {createHash} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {elements} from '../reference/fixed-timestamp-token.mjs';
import {digest, hex, issue, octets, oid, root, signedAttribute} from './synthetic-timestamp.mjs';

const operation = readFileSync(new URL('../vectors/operation-evidence.json', import.meta.url));
const genTime = '20261201000000Z';
const oneSecond = '3003020101';

function der(tag, ...parts) {
  const content = Buffer.concat(parts);
  if (content.length < 0x80)
    return Buffer.concat([Buffer.from([tag, content.length]), content]);
  const size = content.length.toString(16);
  const length = hex(size.length % 2 ? '0' + size : size);
  return Buffer.concat([Buffer.from([tag, 0x80 | length.length]), length, content]);
}
const seq = (...parts) => der(0x30, ...parts);
const contentOf = bytes => elements(bytes)[0].content;
const partsOf = bytes => elements(contentOf(bytes)).map(node => node.raw);
const sorted = list => list.sort(Buffer.compare);

const algorithms = {
  sha512Null: seq(oid('608648016503040203'), hex('0500')),
  sha3: seq(oid('60864801650304020a')),
};
const sha3 = bytes => createHash('sha3-512').update(bytes).digest();
const mlDsa87 = oid('608648016503040313');

// Changes the list [version, digest algorithms, content, certificates, signers] of the
// SignedData. None of these parts is signed.
function outside(token, change) {
  const [type, wrapped] = partsOf(token);
  return seq(type, der(0xa0, seq(...change(partsOf(contentOf(wrapped))))));
}
const signerOf = token => contentOf(partsOf(contentOf(partsOf(token)[1])).at(-1));
const signerCertificate = token => contentOf(partsOf(contentOf(partsOf(token)[1]))[3]);

let serial = 0xc1;
const issued = (form, number = (serial++).toString(16).padStart(4, '0')) =>
  Buffer.from(issue(operation, genTime, number, oneSecond, form).tokenDerBase64, 'base64');
const item = (id, token, rest) => ({id, ...rest, token: {covered: 'operation', genTime,
  accuracySeconds: 1, tokenDerSha256: digest('sha256', token),
  tokenDerBase64: token.toString('base64')}});
const accepted = (id, token) =>
  item(id, token, {result: 'accepted', expected: {genTime, accuracyMicros: 1000000}});
const refused = (id, rule, token) => item(id, token, {result: 'refused', rule});

// A change of the TSTInfo list [version, policy, imprint, serial, genTime, accuracy, nonce].
const withInfo = change => issued({info: plain => seq(...change(partsOf(plain)))});
const withImprint = (algorithm, hash) => withInfo(list => {
  list[2] = seq(algorithm, hash ? octets(hash(operation)) : partsOf(list[2])[1]);
  return list;
});
// A signer whose digest algorithm is the same in the SignedData, in the SignerInfo and in
// the algorithm protection attribute.
function withSignerDigest(algorithm, hash) {
  let info;
  const token = issued({info: plain => (info = plain), attributes: list => {
    if (hash) list[1] = signedAttribute('2a864886f70d010904', octets(hash(info)));
    list[2] = signedAttribute('2a864886f70d010934', seq(algorithm, der(0xa1, mlDsa87)));
    return list;
  }});
  return outside(token, ([version, , content, certificates, signers]) => {
    const signer = partsOf(contentOf(signers));
    signer[2] = algorithm;
    return [version, der(0x31, algorithm), content, certificates, der(0x31, seq(...signer))];
  });
}

const control = issued();
const signer = signerCertificate(control);
const withCertificates = list => outside(issued(), parts =>
  [...parts.slice(0, 3), ...(list ? [der(0xa0, ...list)] : []), parts[4]]);
const subject = partsOf(partsOf(signer)[0])[5];
const keyIdentifier = createHash('sha1')
  .update(contentOf(partsOf(partsOf(signer)[0])[6]).subarray(-2592)).digest();

function twoSigners() {
  // Both tokens have the same serial number, so both signatures cover one TSTInfo.
  const [first, second] = [issued({}, '00f0'), issued({}, '00f0')];
  return outside(first, parts =>
    [...parts.slice(0, 4), der(0x31, ...sorted([signerOf(first), signerOf(second)]))]);
}

const component = 'this component';
const vector = {
  scope: 'Synthetic ML-DSA-87 RFC 3161 tokens with optional fields, other certificates, another signer form or another hash algorithm. Each token has a valid signature. The test reader refuses all but the first, because no other token of this package has that form; a general verifier must read more. A test signer issued the tokens and chose their genTime; no TSA took part. The signer certificate has no subject key identifier extension.',
  issuedByTsa: false,
  genTimeIsSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  rules: {
    'token-certificates': `${component}; RFC 5652, section 5.1, allows any number, and RFC 3161, section 2.4.1, omits them unless the request asks for them`,
    'token-crls': `${component}; optional in RFC 5652, section 5.1`,
    'token-extensions': `${component}; optional in RFC 3161, section 2.4.2`,
    'token-imprint-algorithm': `${component}; RFC 5754, section 2, requires implementations to accept NULL parameters`,
    'token-nonce': `${component}; RFC 3161, section 2.4.2, requires it if the request has one`,
    'token-one-signer': `${component}; RFC 3161, section 2.4.2, allows only signatures of the TSA`,
    'token-signer-algorithm': `RFC 9882, section 3.3, for the parameters; ${component} for the hash function`,
    'token-signer-identifier': `${component}; RFC 5652, section 5.3, requires implementations to receive a key identifier too`,
    'token-tsa': `${component}; optional in RFC 3161, section 2.4.2`,
  },
  trustAnchorDerBase64: root.certificate.toString('base64'),
  covered: {operation: {source: 'the exact bytes of operation-evidence.json',
    sha512: digest('sha512', operation)}},
  tokens: [
    accepted('control', control),
    refused('without-nonce', 'token-nonce', withInfo(list => list.slice(0, -1))),
    refused('tsa-field', 'token-tsa',
      withInfo(list => [...list, der(0xa0, der(0xa4, subject))])),
    refused('extensions-field', 'token-extensions',
      withInfo(list => [...list, der(0xa1, seq(oid('883702'), octets(hex('0500'))))])),
    refused('imprint-algorithm-with-null', 'token-imprint-algorithm',
      withImprint(algorithms.sha512Null)),
    refused('imprint-with-sha3-512', 'token-imprint-algorithm',
      withImprint(algorithms.sha3, sha3)),
    refused('signer-algorithm-with-null', 'token-signer-algorithm',
      withSignerDigest(algorithms.sha512Null)),
    refused('signer-with-sha3-512', 'token-signer-algorithm',
      withSignerDigest(algorithms.sha3, sha3)),
    refused('without-certificate', 'token-certificates', withCertificates(null)),
    refused('root-certificate-first', 'token-certificates',
      withCertificates([root.certificate, signer])),
    refused('root-certificate-last', 'token-certificates',
      withCertificates([signer, root.certificate])),
    refused('empty-crl-field', 'token-crls',
      outside(issued(), parts => [...parts.slice(0, 4), der(0xa1), parts[4]])),
    refused('two-signer-infos', 'token-one-signer', twoSigners()),
    refused('signer-by-key-identifier', 'token-signer-identifier',
      outside(issued(), parts => {
        const [, , ...rest] = partsOf(contentOf(parts[4]));
        const signerInfo = seq(hex('020103'), der(0x80, keyIdentifier), ...rest);
        return [...parts.slice(0, 4), der(0x31, signerInfo)];
      })),
  ],
};
writeFileSync(process.argv[2] ?? new URL('../vectors/timestamp-token-fields.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
