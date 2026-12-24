// Shared by the tests that read ML-DSA-87 timestamp tokens; no reference module imports it.
import assert from 'node:assert/strict';
import {X509Certificate, createHash, verify} from 'node:crypto';

const digest = (algorithm, value) => createHash(algorithm).update(value).digest('hex');

// Splits DER with definite, minimal lengths. The caller checks the number of elements.
export function elements(bytes) {
  const result = [];
  for (let rest = bytes; rest.length !== 0;) {
    let length = rest[1];
    let header = 2;
    if (length >= 0x80) {
      header += length & 0x7f;
      assert(header > 2 && header <= 5 && rest.length >= header, 'DER length form');
      length = rest.readUIntBE(2, header - 2);
      assert(length >= 0x80 && length >= 2 ** (8 * (header - 3)), 'DER minimal length');
    }
    assert(length <= rest.length - header, 'DER content length');
    result.push({tag: rest[0], raw: rest.subarray(0, header + length),
      content: rest.subarray(header, header + length)});
    rest = rest.subarray(header + length);
  }
  return result;
}

export function open(node, ...tags) {
  const list = elements(node.content);
  assert.deepEqual(list.map(item => item.tag), tags, 'DER structure');
  return list;
}

const SHA512 = '300b0609608648016503040203';
const ML_DSA_87 = '300b0609608648016503040313';
const TST_INFO = '060b2a864886f70d0109100104';
const rawHex = node => node.raw.toString('hex');

// RFC 3161 section 2.4.2: a fraction must not end in zero, and midnight is 000000 of
// the next day. Date.parse moves an hour of 24 and a day such as February 30 forward, so
// the result must give the same text again. A second of 60 is refused. A part below one
// microsecond is rounded up, so the result is never earlier than the stated time.
function timeMicros(text) {
  const parts = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:\.(\d*[1-9]))?Z$/.exec(text);
  assert(parts, 'genTime');
  const [, year, month, day, hour, minute, second, fraction = ''] = parts;
  const whole = Date.parse(`${year}-${month}-${day}T${hour}:${minute}:${second}Z`);
  assert(Number.isSafeInteger(whole) && new Date(whole).toISOString() ===
    `${year}-${month}-${day}T${hour}:${minute}:${second}.000Z`, 'genTime');
  return BigInt(whole) * 1000n + BigInt(fraction.slice(0, 6).padEnd(6, '0')) +
    (fraction.length > 6 ? 1n : 0n);
}

function integer(node) {
  const {content} = node;
  assert(content.length > 0 && !(content.length > 1 &&
    (content[0] === 0 && content[1] < 0x80 || content[0] === 0xff && content[1] >= 0x80)),
  'DER minimal integer');
  return BigInt.asIntN(8 * content.length, BigInt('0x' + content.toString('hex')));
}

// Accuracy ::= SEQUENCE {seconds INTEGER, millis [0] (1..999), micros [1] (1..999)}, each
// optional, once and in this order. An absent field is zero. RFC 3161 gives no range for
// the seconds.
function statedAccuracy(node) {
  let previous = -1;
  let total = 0n;
  for (const field of elements(node.content)) {
    const rank = [0x02, 0x80, 0x81].indexOf(field.tag);
    assert(rank > previous, 'accuracy field order');
    previous = rank;
    const value = integer(field);
    if (rank === 0) assert(value >= 0n, 'accuracy seconds');
    else assert(value >= 1n && value <= 999n, 'accuracy range');
    total += value * [1000000n, 1000n, 1n][rank];
  }
  return total;
}

// The latest creation time in microseconds, or null. The accuracy in the token always
// decides. policyAccuracyMicros is what the caller has configured for this TSA, and it
// is used only if the token states no accuracy.
export function latestTime({genTimeMicros, accuracyMicros}, policyAccuracyMicros = null) {
  const accuracy = accuracyMicros ?? policyAccuracyMicros;
  return accuracy === null ? null : genTimeMicros + BigInt(accuracy);
}

export const isBefore = (latest, deadline) =>
  latest !== null && latest < BigInt(Date.parse(deadline)) * 1000n;

// Reads the synthetic tokens of this package for its tests. It is not a general RFC 3161
// verifier. It does not read requests, policies, version or serial numbers, the nonce
// value, certificate identifiers, validity periods or purposes, and it does not check the
// order of the signed attributes.
export function checkFixedToken(token, coveredBytes, anchorBytes) {
  const [contentInfo, ...trailing] = elements(token);
  assert.equal(trailing.length, 0, 'trailing token bytes');
  const [contentType, wrapped] = open(contentInfo, 0x06, 0xa0);
  assert.equal(rawHex(contentType), '06092a864886f70d010702', 'signed-data');
  const [signedData] = open(wrapped, 0x30);
  const [, , encapsulated, certificates, signerInfos] =
    open(signedData, 0x02, 0x31, 0x30, 0xa0, 0x31);
  const [eContentType, eContent] = open(encapsulated, 0x06, 0xa0);
  assert.equal(rawHex(eContentType), TST_INFO, 'eContentType');
  const [{content: info}] = open(eContent, 0x04);
  const [certificateNode] = open(certificates, 0x30);
  const [signerInfo] = open(signerInfos, 0x30);
  const [, , digestAlgorithm, signedAttributes, signatureAlgorithm, signature] =
    open(signerInfo, 0x02, 0x30, 0x30, 0xa0, 0x30, 0x04);
  assert.equal(rawHex(digestAlgorithm), SHA512, 'digest algorithm');
  assert.equal(rawHex(signatureAlgorithm), ML_DSA_87, 'signature algorithm');

  const signer = new X509Certificate(certificateNode.raw);
  const root = new X509Certificate(anchorBytes);
  assert.equal(root.publicKey.asymmetricKeyType, 'ml-dsa-87', 'root key');
  assert.equal(signer.publicKey.asymmetricKeyType, 'ml-dsa-87', 'signer key');
  assert(root.ca && signer.checkIssued(root) && signer.verify(root.publicKey), 'certificate chain');

  const attributeNodes = elements(signedAttributes.content);
  const attributes = new Map(attributeNodes.map(node => {
    const [type, values] = open(node, 0x06, 0x31);
    return [rawHex(type), values.content];
  }));
  assert.equal(attributes.size, attributeNodes.length, 'repeated attribute');
  assert.equal(attributes.get('06092a864886f70d010903')?.toString('hex'), TST_INFO,
    'content-type attribute');
  assert.equal(attributes.get('06092a864886f70d010904')?.toString('hex'),
    '0440' + digest('sha512', info), 'message digest');
  // RFC 5652 section 5.4: the signed bytes carry the SET OF tag, not [0].
  const signedBytes = Buffer.from(signedAttributes.raw);
  signedBytes[0] = 0x31;
  assert(verify(null, signedBytes, signer.publicKey, signature.content), 'CMS signature');

  const [tstInfo] = open({content: info}, 0x30);
  const fields = elements(tstInfo.content);
  const hasAccuracy = fields[5]?.tag === 0x30;
  assert.deepEqual(fields.map(item => item.tag),
    [0x02, 0x06, 0x30, 0x02, 0x18, ...(hasAccuracy ? [0x30] : []), 0x02], 'DER structure');
  const [, , messageImprint, , genTime, accuracy] = fields;
  assert.equal(rawHex(messageImprint), '304f' + SHA512 + '0440' + digest('sha512', coveredBytes),
    'message imprint');
  // Node's ascii decoder clears the high bit of each byte; latin1 keeps it.
  const text = genTime.content.toString('latin1');
  return {genTime: text, genTimeMicros: timeMicros(text),
    accuracyMicros: hasAccuracy ? statedAccuracy(accuracy) : null};
}
