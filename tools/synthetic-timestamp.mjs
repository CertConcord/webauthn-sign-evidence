// Issues synthetic ML-DSA-87 RFC 3161 tokens for the timestamp vectors. Importing it
// creates one test root and signer in memory; their keys are never written.
import {createHash, generateKeyPairSync, sign} from 'node:crypto';

export const digest = (algorithm, value) => createHash(algorithm).update(value).digest('hex');
export const hex = value => Buffer.from(value, 'hex');

function der(tag, ...parts) {
  const content = Buffer.concat(parts);
  if (content.length < 0x80) return Buffer.concat([Buffer.from([tag, content.length]), content]);
  const size = content.length.toString(16);
  const length = hex(size.length % 2 ? '0' + size : size);
  return Buffer.concat([Buffer.from([tag, 0x80 | length.length]), length, content]);
}
const seq = (...parts) => der(0x30, ...parts);
export const oid = value => der(0x06, hex(value));
const int = value => der(0x02, hex(value));
export const octets = value => der(0x04, value);
const text = (tag, value) => der(tag, Buffer.from(value, 'ascii'));
const name = value => seq(der(0x31, seq(oid('550403'), text(0x0c, value))));
const TRUE = der(0x01, hex('ff'));
const SHA512 = seq(oid('608648016503040203'));
const ML_DSA_87 = seq(oid('608648016503040313'));
const TST_INFO = oid('2a864886f70d0109100104');
const POLICY = oid('883701'); // 2.999.1, in the arc reserved for examples.
const NONCE = int('5a17c3');
const extension = (id, value) => seq(oid(id), TRUE, octets(value));

// RFC 5280 requires UTCTime through 2049 and GeneralizedTime from 2050.
export const utcTime = value => text(0x17, value);
export const generalizedTime = value => text(0x18, value);
const oneYear = [utcTime('261130000000Z'), utcTime('271201000000Z')];

function certificate({subject, issuer, key, issuerKey, serial, validity, extensions}) {
  const tbs = seq(der(0xa0, int('02')), int(serial), ML_DSA_87, name(issuer),
    seq(...validity), name(subject),
    key.publicKey.export({type: 'spki', format: 'der'}), der(0xa3, seq(...extensions)));
  return seq(tbs, ML_DSA_87,
    der(0x03, Buffer.from([0]), sign(null, tbs, issuerKey.privateKey)));
}

const rootName = 'CertConcord synthetic ML-DSA-87 test root';
const signerName = 'CertConcord synthetic timestamp signer';
export function newRoot({key = generateKeyPairSync('ml-dsa-87'), subject = rootName,
  ca = true, validity = oneYear, serial = '01'} = {}) {
  return {key, certificate: certificate({subject, issuer: subject, key,
    issuerKey: key, serial, validity, extensions: [extension('551d13', seq(...(ca ? [TRUE] : []))),
      extension('551d0f', der(0x03, hex('0204')))]})};
}
export const root = newRoot();
const signerKey = generateKeyPairSync('ml-dsa-87');
// Unless the caller asks otherwise, every signer certificate has the same key and is issued
// by the key of the root above. The issuer must have the name of that root.
export function newSigner({validity = oneYear, serial = '02', issuer = root, ownKey = false} = {}) {
  const key = ownKey ? generateKeyPairSync('ml-dsa-87') : signerKey;
  return {key, serial, certificate: certificate({subject: signerName, issuer: rootName,
    key, issuerKey: issuer.key, serial, validity, extensions: [
      extension('551d13', seq()), extension('551d0f', der(0x03, hex('0780'))),
      extension('551d25', seq(oid('2b06010505070308')))]})};
}
const defaultSigner = newSigner();

const imprint = covered => seq(SHA512, octets(hex(digest('sha512', covered))));
export const request = covered => seq(int('01'), imprint(covered), POLICY, NONCE, TRUE);
export const signedAttribute = (id, value) => seq(oid(id), der(0x31, value));

// An accuracy other than one second is given as DER in hex; an empty string omits it.
// form.info and form.attributes change the TSTInfo and the signed attributes before signing;
// form.order takes the attributes in the order of DER and gives the one to write.
// form.unsignedAttributes is DER in hex after the signature. form.signer is a certificate
// from newSigner.
const oneSecond = '3003020101';
export function issue(covered, genTime, serial, accuracyDerHex = oneSecond, form = {}) {
  const plain = seq(int('01'), POLICY, imprint(covered), int(serial), text(0x18, genTime),
    hex(accuracyDerHex), NONCE);
  const info = form.info?.(plain) ?? plain;
  const signer = form.signer ?? defaultSigner;
  const issuerSerial = seq(seq(der(0xa4, name(rootName))), int(signer.serial));
  const list = [
    signedAttribute('2a864886f70d010903', TST_INFO),
    signedAttribute('2a864886f70d010904', octets(hex(digest('sha512', info)))),
    signedAttribute('2a864886f70d010934', seq(SHA512, der(0xa1, ML_DSA_87.subarray(2)))),
    // ESSCertIDv2 with its default SHA-256, which DER omits.
    signedAttribute('2a864886f70d010910022f', seq(seq(seq(
      octets(hex(digest('sha256', signer.certificate))), issuerSerial)))),
  ];
  const sorted = (form.attributes?.(list) ?? list).sort(Buffer.compare);
  const attributes = der(0x31, ...(form.order?.(sorted) ?? sorted));
  const signature = sign(null, attributes, signer.key.privateKey);
  const retagged = Buffer.from(attributes);
  retagged[0] = 0xa0;
  const token = seq(oid('2a864886f70d010702'), der(0xa0, seq(int('03'), der(0x31, SHA512),
    seq(TST_INFO, der(0xa0, octets(info))), der(0xa0, signer.certificate),
    der(0x31, seq(int('01'), seq(name(rootName), int(signer.serial)), SHA512, retagged,
      ML_DSA_87, octets(signature), hex(form.unsignedAttributes ?? ''))))));
  return {genTime, ...(accuracyDerHex === oneSecond ? {accuracySeconds: 1} : {accuracyDerHex}),
    tokenDerSha256: digest('sha256', token), tokenDerBase64: token.toString('base64')};
}
