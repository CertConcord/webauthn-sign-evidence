// Builds vectors/timestamp-coverage.json over the exact bytes of
// vectors/operation-evidence.json. Keys are generated in memory and discarded,
// so a rebuild yields new test roots and new, equally valid tokens.
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const digest = (algorithm, value) => createHash(algorithm).update(value).digest('hex');
const hex = value => Buffer.from(value, 'hex');

function der(tag, ...parts) {
  const content = Buffer.concat(parts);
  if (content.length < 0x80) return Buffer.concat([Buffer.from([tag, content.length]), content]);
  const size = content.length.toString(16);
  const length = hex(size.length % 2 ? '0' + size : size);
  return Buffer.concat([Buffer.from([tag, 0x80 | length.length]), length, content]);
}
const seq = (...parts) => der(0x30, ...parts);
const oid = value => der(0x06, hex(value));
const int = value => der(0x02, hex(value));
const octets = value => der(0x04, value);
const text = (tag, value) => der(tag, Buffer.from(value, 'ascii'));
const name = value => seq(der(0x31, seq(oid('550403'), text(0x0c, value))));
const TRUE = der(0x01, hex('ff'));
const SHA512 = seq(oid('608648016503040203'));
const ML_DSA_87 = seq(oid('608648016503040313'));
const TST_INFO = oid('2a864886f70d0109100104');
const POLICY = oid('883701'); // 2.999.1, in the arc reserved for examples.
const NONCE = int('5a17c3');
const extension = (id, value) => seq(oid(id), TRUE, octets(value));

function certificate({subject, issuer, key, issuerKey, serial, extensions}) {
  const tbs = seq(der(0xa0, int('02')), int(serial), ML_DSA_87, name(issuer),
    seq(text(0x17, '261130000000Z'), text(0x17, '271201000000Z')), name(subject),
    key.publicKey.export({type: 'spki', format: 'der'}), der(0xa3, seq(...extensions)));
  return seq(tbs, ML_DSA_87,
    der(0x03, Buffer.from([0]), sign(null, tbs, issuerKey.privateKey)));
}

const rootName = 'CertConcord synthetic ML-DSA-87 test root';
const signerName = 'CertConcord synthetic timestamp signer';
function newRoot() {
  const key = generateKeyPairSync('ml-dsa-87');
  return {key, certificate: certificate({subject: rootName, issuer: rootName, key,
    issuerKey: key, serial: '01', extensions: [extension('551d13', seq(TRUE)),
      extension('551d0f', der(0x03, hex('0204')))]})};
}
const root = newRoot();
const signerKey = generateKeyPairSync('ml-dsa-87');
const signerCertificate = certificate({subject: signerName, issuer: rootName,
  key: signerKey, issuerKey: root.key, serial: '02', extensions: [
    extension('551d13', seq()), extension('551d0f', der(0x03, hex('0780'))),
    extension('551d25', seq(oid('2b06010505070308')))]});

const imprint = covered => seq(SHA512, octets(hex(digest('sha512', covered))));
const request = covered => seq(int('01'), imprint(covered), POLICY, NONCE, TRUE);
const attribute = (id, value) => seq(oid(id), der(0x31, value));

function issue(covered, genTime, serial) {
  const info = seq(int('01'), POLICY, imprint(covered), int(serial), text(0x18, genTime),
    seq(int('01')), NONCE); // Accuracy of one second.
  const issuerSerial = seq(seq(der(0xa4, name(rootName))), int('02'));
  const attributes = der(0x31, ...[
    attribute('2a864886f70d010903', TST_INFO),
    attribute('2a864886f70d010904', octets(hex(digest('sha512', info)))),
    attribute('2a864886f70d010934', seq(SHA512, der(0xa1, ML_DSA_87.subarray(2)))),
    // ESSCertIDv2 with its default SHA-256, which DER omits.
    attribute('2a864886f70d010910022f', seq(seq(seq(
      octets(hex(digest('sha256', signerCertificate))), issuerSerial)))),
  ].sort(Buffer.compare));
  const signature = sign(null, attributes, signerKey.privateKey);
  const retagged = Buffer.from(attributes);
  retagged[0] = 0xa0;
  const token = seq(oid('2a864886f70d010702'), der(0xa0, seq(int('03'), der(0x31, SHA512),
    seq(TST_INFO, der(0xa0, octets(info))), der(0xa0, signerCertificate),
    der(0x31, seq(int('01'), seq(name(rootName), int('02')), SHA512, retagged,
      ML_DSA_87, octets(signature))))));
  return {genTime, accuracySeconds: 1, tokenDerSha256: digest('sha256', token), tokenDerBase64: token.toString('base64')};
}

const snapshot = read('operation-evidence.json');
const signatureHex = JSON.parse(snapshot).signingOperation.signatureHex;
const otherSignatureHex = JSON.parse(read('optional-jws.json')).signatureHex;
const otherSnapshot = Buffer.from(snapshot.toString('utf8')
  .replace(signatureHex, otherSignatureHex), 'utf8');
const vector = {
  scope: 'Synthetic ML-DSA-87 RFC 3161 tokens over the exact bytes of operation-evidence.json. The test roots, signer and every genTime are chosen for the test; no TSA issued these tokens.',
  snapshot: {
    path: 'vectors/operation-evidence.json',
    bytes: snapshot.length,
    sha512: digest('sha512', snapshot),
    signatureHash: digest('sha256', hex(signatureHex)),
    firstCommit: '23192ec',
    firstCommittedAt: '2026-11-26T21:07:28Z',
  },
  otherSnapshot: {
    derivation: 'operation-evidence.json with signingOperation.signatureHex replaced by signatureHex of optional-jws.json',
    bytes: otherSnapshot.length,
    sha512: digest('sha512', otherSnapshot),
    signatureHash: digest('sha256', hex(otherSignatureHex)),
  },
  classicalDeadline: '2026-12-02T00:00:00Z',
  genTimeIsSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  trustAnchorDerBase64: root.certificate.toString('base64'),
  unrelatedAnchorDerBase64: newRoot().certificate.toString('base64'),
  requestDerBase64: request(snapshot).toString('base64'),
  otherRequestDerBase64: request(otherSnapshot).toString('base64'),
  tokens: {
    beforeDeadline: issue(snapshot, '20261201000000Z', '11'),
    atDeadline: issue(snapshot, '20261201235959Z', '12'),
    afterDeadline: issue(snapshot, '20261202000000Z', '13'),
    otherSignature: issue(otherSnapshot, '20261201000000Z', '14'),
  },
};
writeFileSync(new URL('../vectors/timestamp-coverage.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n');
