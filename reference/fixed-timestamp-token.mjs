// Shared by the tests that read ML-DSA-87 timestamp tokens; no reference module imports it.
import assert from 'node:assert/strict';
import {X509Certificate, createHash, verify} from 'node:crypto';

const digest = (algorithm, value) => createHash(algorithm).update(value).digest('hex');

// Splits DER with one-byte tags and definite, minimal lengths. The caller checks the tags
// and the number of elements.
export function elements(bytes) {
  const result = [];
  for (let rest = bytes; rest.length !== 0;) {
    assert((rest[0] & 0x1f) !== 0x1f, 'DER tag form');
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
const SIGNING_CERTIFICATE = '060b2a864886f70d010910020c';
const SIGNING_CERTIFICATE_V2 = '060b2a864886f70d010910022f';
const KEY_USAGE = '0603551d0f';
const EXTENDED_KEY_USAGE = '0603551d25';
const BASIC_CONSTRAINTS = '0603551d13';
const TIMESTAMPING = '2b06010505070308';
const ML_DSA_87_KEY = `30820a32${ML_DSA_87}03820a2100`;
const utf8 = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});
const rawHex = node => node.raw.toString('hex');

function only(bytes, tag) {
  const [node, ...rest] = elements(bytes);
  assert(node?.tag === tag && rest.length === 0);
  return node.content;
}

function named(error, step) {
  try {
    return step();
  } catch {
    throw new Error(error);
  }
}

// An object identifier: each number ends, and none starts with a zero byte 0x80.
function objectIdentifier(node) {
  assert(node.tag === 0x06 &&
    /^(?:(?!80)(?:[89a-f][0-9a-f])*[0-7][0-9a-f])+$/.test(node.content.toString('hex')));
}

// The content of a BIT STRING: the number of unused bits, which are zero, and the bits.
function checkBits(content) {
  assert(content[0] <= 7 && (content.at(-1) & (1 << content[0]) - 1) === 0);
}

function checkName(node) {
  const sets = elements(only(node.raw, 0x30));
  assert(sets.length > 0);
  for (const set of sets) {
    const attributes = elements(only(set.raw, 0x31));
    assert(attributes.length > 0);
    for (const attribute of attributes) {
      const [type, value, ...rest] = elements(only(attribute.raw, 0x30));
      objectIdentifier(type);
      assert(rest.length === 0 && value.content.length > 0);
      if (value.tag === 0x0c) utf8.decode(value.content);
      else assert(value.tag === 0x13 &&
        /^[A-Za-z0-9 '()+,\-./:=?]+$/.test(value.content.toString('latin1')));
    }
  }
}

// RFC 5280 section 4.1.2.5: UTCTime through 2049, GeneralizedTime from 2050. Years 50 to 99
// of a UTCTime are in the twentieth century.
function certificateTime({tag, content}) {
  const text = content.toString('latin1');
  if (tag === 0x17) {
    assert(/^\d{12}Z$/.test(text));
    return timeMicros((text < '5' ? '20' : '19') + text);
  }
  assert(tag === 0x18 && /^\d{14}Z$/.test(text) && text >= '2050');
  return timeMicros(text);
}

// The extensions of a certificate. Of those under 2.5.29, the arc of RFC 5280, only the three
// that are read here are allowed. Another extension is not read, also not if it is critical.
function readExtensions(field) {
  const list = elements(only(field.content, 0x30));
  assert(list.length > 0);
  const found = new Set();
  let ca = false, usage;
  for (const node of list) {
    const [type] = elements(only(node.raw, 0x30));
    objectIdentifier(type);
    const identifier = rawHex(type);
    assert(!found.has(identifier));
    found.add(identifier);
    const {value} = extension([node], identifier);
    if (identifier === BASIC_CONSTRAINTS) {
      const [flag, pathLength, ...rest] = elements(only(value, 0x30));
      assert(rest.length === 0 && (!flag || rawHex(flag) === '0101ff'));
      assert(!pathLength || pathLength.tag === 0x02 && integer(pathLength) >= 0n);
      ca = flag !== undefined;
    } else if (identifier === KEY_USAGE) {
      usage = only(value, 0x03);
      checkBits(usage);
      assert(usage.subarray(1).some(byte => byte !== 0));
    } else if (identifier === EXTENDED_KEY_USAGE) {
      const purposes = elements(only(value, 0x30));
      assert(purposes.length > 0);
      purposes.forEach(objectIdentifier);
    } else {
      assert(!type.content.toString('hex').startsWith('551d'));
    }
  }
  // Without a key usage extension the key may sign certificates; with one, bit 5 decides.
  return ca && (!usage || (usage[1] & 0x04) !== 0);
}

// Reads a whole certificate, so that no part of it is left to the certificate parser of one
// implementation. Its own signature is not verified here.
function certificateForm(bytes) {
  const [signed, algorithm, signature, ...more] = elements(only(bytes, 0x30));
  assert(signed.tag === 0x30 && rawHex(algorithm) === ML_DSA_87 && more.length === 0);
  assert(signature.tag === 0x03 && signature.content[0] === 0);
  const [version, serialNumber, inner, issuer, period, subject, key, ...others] =
    elements(signed.content);
  assert(rawHex(version) === 'a003020102' && serialNumber.tag === 0x02);
  integer(serialNumber);
  assert.equal(rawHex(inner), ML_DSA_87);
  checkName(issuer);
  const [notBefore, notAfter, ...rest] = elements(only(period.raw, 0x30));
  assert.equal(rest.length, 0);
  checkName(subject);
  assert(rawHex(key).startsWith(ML_DSA_87_KEY));
  let previous = -1;
  let signsCertificates = false;
  for (const field of others) {
    const rank = [0x81, 0x82, 0xa3].indexOf(field.tag);
    assert(rank > previous);
    previous = rank;
    if (rank === 2) signsCertificates = readExtensions(field);
    else checkBits(field.content);
  }
  return {issuer: issuer.raw, serialNumber: serialNumber.raw, subject: subject.raw,
    validity: {notBefore: certificateTime(notBefore), notAfter: certificateTime(notAfter)},
    afterKey: Buffer.concat(others.map(node => node.raw)), signsCertificates};
}

// The one extension with this identifier, or undefined.
function extension(list, identifier) {
  const found = list.filter(node => {
    const [type] = elements(node.content);
    return type && rawHex(type) === identifier;
  });
  if (found.length === 0) return undefined;
  assert(found.length === 1 && found[0].tag === 0x30);
  const [, ...parts] = elements(found[0].content);
  const critical = parts.length === 2;
  if (critical) assert.equal(rawHex(parts.shift()), '0101ff');
  assert(parts.length === 1 && parts[0].tag === 0x04);
  return {critical, value: parts[0].content};
}

// The certificate must be one for timestamping: RFC 3161 section 2.3 requires one critical
// extended key usage extension with only this purpose. A key usage extension may be absent;
// if present, it must allow signatures (digitalSignature or nonRepudiation). The argument is
// what follows the public key in the signed fields. No other extension is checked, also not
// an unknown critical one.
export function checkPurpose(afterPublicKey) {
  let list;
  try {
    const fields = elements(afterPublicKey).filter(node => node.tag === 0xa3);
    assert(fields.length === 1);
    list = elements(only(fields[0].content, 0x30));
    const {critical, value} = extension(list, EXTENDED_KEY_USAGE);
    assert(critical && only(only(value, 0x30), 0x06).toString('hex') === TIMESTAMPING);
  } catch {
    throw new Error('certificate purpose');
  }
  try {
    const usage = extension(list, KEY_USAGE);
    if (!usage) return;
    const bits = only(usage.value, 0x03);
    const unused = bits[0];
    assert(unused <= 7 && (bits.at(-1) & (1 << unused) - 1) === 0 && (bits[1] & 0xc0) !== 0);
  } catch {
    throw new Error('certificate key usage');
  }
}

// The certificate and the name in SignerInfo are not signed, but this attribute is. It must
// hold one ESSCertIDv2 of RFC 5035 without policies and without a stated hash algorithm,
// which then is SHA-256. The issuer and the serial number in it are optional. The first
// version of the attribute must be absent, because this reader does not compare it.
function checkIdentifier(attributes, certificate, {issuer, serialNumber}) {
  const attribute = attributes.get(SIGNING_CERTIFICATE_V2);
  assert(attribute, 'no certificate identifier');
  assert(!attributes.has(SIGNING_CERTIFICATE), 'certificate identifier form');
  let hash, name, issuerName, serial;
  try {
    const parts = elements(only(only(only(attribute, 0x30), 0x30), 0x30));
    [hash, name] = parts;
    assert(hash.tag === 0x04 && parts.length <= 2);
    if (name) {
      assert(name.tag === 0x30);
      const [names, number, ...rest] = elements(name.content);
      assert(names.tag === 0x30 && number.tag === 0x02 && rest.length === 0);
      issuerName = only(names.content, 0xa4);
      serial = number.raw;
    }
  } catch {
    throw new Error('certificate identifier form');
  }
  assert(hash.content.toString('hex') === digest('sha256', certificate.raw),
    'identifier of another certificate');
  assert(!name || issuerName.equals(issuer) && serial.equals(serialNumber),
    'name in the certificate identifier');
}

// RFC 3161 section 2.4.2: a fraction must not end in zero, and midnight is 000000 of
// the next day. Date.parse moves an hour of 24 and a day such as February 30 forward, so
// the result must give the same text again. A second of 60 is refused. A part below one
// microsecond is rounded up, so the result is never earlier than the stated time.
export function timeMicros(text) {
  const parts = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:\.(\d*[1-9]))?Z$/.exec(text);
  assert(parts, 'genTime');
  const [, year, month, day, hour, minute, second, fraction = ''] = parts;
  const whole = Date.parse(`${year}-${month}-${day}T${hour}:${minute}:${second}Z`);
  assert(Number.isSafeInteger(whole) && new Date(whole).toISOString() ===
    `${year}-${month}-${day}T${hour}:${minute}:${second}.000Z`, 'genTime');
  return BigInt(whole) * 1000n + BigInt(fraction.slice(0, 6).padEnd(6, '0')) +
    (fraction.length > 6 ? 1n : 0n);
}

export function integer(node) {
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

// Whether the token can only have been created while both of its certificates were valid:
// genTime is not before notBefore, and the latest time is not after notAfter. RFC 5280
// includes both ends. That this holds for the certificates of the TSA is a rule of this
// component. It does not compare the certificates with the present time.
export function withinValidity(result, policyAccuracyMicros = null) {
  const latest = latestTime(result, policyAccuracyMicros);
  return latest !== null && result.validity.every(({notBefore, notAfter}) =>
    notBefore <= result.genTimeMicros && latest <= notAfter);
}

// Reads the synthetic tokens of this package for its tests. It is not a general RFC 3161
// verifier. It does not read requests, policies, version or serial numbers, the nonce
// value, the set of digest algorithms or the values of signed attributes other than
// content-type, message-digest and the certificate identifier, and it does not check the
// order of the signed attributes. It returns the signer certificate, and the validity periods
// of this certificate and of the root in this order, which the caller applies with
// withinValidity.
export function checkFixedToken(token, coveredBytes, anchorBytes) {
  const [contentInfo, ...trailing] = elements(token);
  assert.equal(trailing.length, 0, 'trailing token bytes');
  assert.equal(contentInfo?.tag, 0x30, 'DER structure');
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
  const [, signerName, digestAlgorithm, signedAttributes, signatureAlgorithm, signature] =
    open(signerInfo, 0x02, 0x30, 0x30, 0xa0, 0x30, 0x04);
  assert.equal(rawHex(digestAlgorithm), SHA512, 'digest algorithm');
  assert.equal(rawHex(signatureAlgorithm), ML_DSA_87, 'signature algorithm');

  const [[signer, signerForm], [root, rootForm]] =
    [[certificateNode.raw, 'signer'], [anchorBytes, 'root']].map(([bytes, whose]) => {
      const error = whose + ' certificate form';
      const [certificate, type] = named(error, () => {
        const read = new X509Certificate(bytes);
        return [read, read.publicKey.asymmetricKeyType];
      });
      assert.equal(type, 'ml-dsa-87', whose + ' key');
      return [certificate, named(error, () => certificateForm(bytes))];
    });
  assert(rootForm.signsCertificates && signerForm.issuer.equals(rootForm.subject) && root.ca &&
    signer.checkIssued(root) && signer.verify(root.publicKey), 'certificate chain');
  assert(signerName.content.equals(Buffer.concat([signerForm.issuer, signerForm.serialNumber])),
    'signer name');

  const attributeNodes = elements(signedAttributes.content);
  const attributes = new Map(attributeNodes.map(node => {
    assert.equal(node.tag, 0x30, 'DER structure');
    const [type, values] = open(node, 0x06, 0x31);
    return [rawHex(type), values.content];
  }));
  assert.equal(attributes.size, attributeNodes.length, 'repeated attribute');
  assert.equal(attributes.get('06092a864886f70d010903')?.toString('hex'), TST_INFO,
    'content-type attribute');
  assert.equal(attributes.get('06092a864886f70d010904')?.toString('hex'),
    '0440' + digest('sha512', info), 'message digest');
  checkIdentifier(attributes, certificateNode, signerForm);
  checkPurpose(signerForm.afterKey);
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
  assert(!text.startsWith('0000'), 'genTime');
  return {genTime: text, genTimeMicros: timeMicros(text),
    accuracyMicros: hasAccuracy ? statedAccuracy(accuracy) : null,
    signer, validity: [signerForm.validity, rootForm.validity]};
}
