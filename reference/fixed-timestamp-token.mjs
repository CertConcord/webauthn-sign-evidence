// Shared by the tests that read ML-DSA-87 timestamp tokens.
import assert from 'node:assert/strict';
import {X509Certificate, createHash, verify} from 'node:crypto';
import {byteView} from './native-bytes.mjs';

const digest = (algorithm, value) => createHash(algorithm).update(value).digest('hex');

// Splits DER with one-byte tags and definite, minimal lengths. The caller checks the tags
// and the number of elements.
export function elements(bytes) {
  const result = [];
  for (let rest = byteView(bytes); rest.length !== 0;) {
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

// Without deepEqual, whose message for two long lists can take many seconds.
const same = (list, other) =>
  list.length === other.length && list.every((item, at) => item === other[at]);
const hasTags = (list, ...tags) => same(list.map(item => item.tag), tags);

export function open(node, ...tags) {
  const list = elements(node.content);
  assert(hasTags(list, ...tags), 'DER structure');
  return list;
}

// The forms that a standard allows and this reader does not read. If the first rule that fails
// is one of them, the error has its name in limit. Any other error, also one of Node.js, has none.
export const limits = Object.freeze(['no-certificates', 'more-certificates', 'crls',
  'more-signer-infos', 'signer-key-identifier', 'unsigned-attributes', 'digest-algorithm',
  'signature-algorithm', 'more-certificate-identifiers', 'certificate-identifier-hash',
  'signing-certificate-v1', 'certificate-extension', 'certificate-name-string',
  'no-nonce', 'ordering', 'tsa', 'extensions', 'imprint-algorithm']);

const withLimit = (error, limit) => limits.includes(limit) ? Object.assign(error, {limit}) : error;

// Refuses unless the condition holds. limitOf gives the name of the limit, if it is one; input
// that it cannot read is no limit.
function check(condition, message, limitOf) {
  if (condition) return;
  let limit;
  try {
    limit = limitOf();
  } catch {
    limit = undefined;
  }
  throw withLimit(new assert.AssertionError({message}), limit);
}

const SHA512 = '300b0609608648016503040203';
const ML_DSA_87 = '300b0609608648016503040313';
const SHA3_512 = '300b060960864801650304020a';
const SHAKE256 = '300b060960864801650304020c';
// RFC 9882, table 1: SHA-384 and SHA3-384 too for ML-DSA-65, and for ML-DSA-44 also SHA-256,
// SHA3-256 and SHAKE128
const FOR_ML_DSA_65 = [SHA512, SHA3_512, SHAKE256,
  '300b0609608648016503040202', '300b0609608648016503040209'];
const OTHER_ML_DSA = new Map([
  ['300b0609608648016503040312', FOR_ML_DSA_65],
  ['300b0609608648016503040311', [...FOR_ML_DSA_65, '300b0609608648016503040201',
    '300b0609608648016503040208', '300b060960864801650304020b']]]);
const TST_INFO = '060b2a864886f70d0109100104';
const SIGNING_CERTIFICATE = '060b2a864886f70d010910020c';
const SIGNING_CERTIFICATE_V2 = '060b2a864886f70d010910022f';
const SIGNING_TIME = '06092a864886f70d010905';
// RFC 6211 prints the first identifier, and IANA registers the second.
const ALGORITHM_PROTECTION = ['06092a864886f70d010934', '060b2a864886f70d0109100234'];
const KEY_USAGE = '0603551d0f';
const EXTENDED_KEY_USAGE = '0603551d25';
const BASIC_CONSTRAINTS = '0603551d13';
const PROCESSED = [BASIC_CONSTRAINTS, KEY_USAGE, EXTENDED_KEY_USAGE];
const SUBJECT_KEY_IDENTIFIER = '0603551d0e';
const AUTHORITY_KEY_IDENTIFIER = '0603551d23';
const TIMESTAMPING = '2b06010505070308';
const ML_DSA_87_KEY = `30820a32${ML_DSA_87}03820a2100`;
const SHA256_WITH_RSA = '300d06092a864886f70d01010b0500';
const RSA_KEY = '300d06092a864886f70d0101010500';
const utf8 = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});
const rawHex = node => node.raw.toString('hex');

// RFC 5652 section 5.3: signed attributes are DER, in which the elements of a SET OF are in the
// order of their bytes.
export const inOrder = list => list.every((node, at) =>
  at === 0 || Buffer.compare(list[at - 1].raw, node.raw) <= 0);

function only(bytes, tag) {
  const [node, ...rest] = elements(bytes);
  assert(node?.tag === tag && rest.length === 0);
  return node.content;
}

function named(error, step) {
  try {
    return step();
  } catch (cause) {
    throw withLimit(new Error(error), cause?.limit);
  }
}

// An object identifier: each number ends, and none starts with a zero byte 0x80.
export function objectIdentifier(node) {
  assert(node.tag === 0x06 &&
    /^(?:(?!80)(?:[89a-f][0-9a-f])*[0-7][0-9a-f])+$/.test(node.content.toString('hex')));
}

// DigestAlgorithms is retained without selecting an algorithm from it.
export function checkDigestIdentifiers(content) {
  for (const node of elements(content)) {
    assert.equal(node.tag, 0x30);
    objectIdentifier(elements(node.content)[0]);
  }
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
      // RFC 5280 section 4.1.2.4: TeletexString, UniversalString and BMPString in older names
      else check(value.tag === 0x13 &&
        /^[A-Za-z0-9 '()+,\-./:=?]+$/.test(value.content.toString('latin1')), 'name string',
      () => [0x14, 0x1c, 0x1e].includes(value.tag) && 'certificate-name-string');
    }
    // DER writes the elements of a SET OF in the order of their bytes. This comes after the
    // strings, so that a name with a string that is not read is still reported as not read.
    assert(attributes.every(({raw}, index) => index === 0 || Buffer.compare(attributes[index - 1].raw, raw) <= 0));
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

// X.690 section 11.2.2: DER leaves out the 0 bits at the end of a list of named bits, so the last
// bit of a key usage is 1. The first byte is the number of unused bits after it.
const endsWithOne = bits => (bits.at(-1) >> bits[0] & 1) === 1;

// The extensions of a certificate. Of those under 2.5.29, the arc of RFC 5280, only the ones
// that are read here are allowed: three, and in an RSA certificate also the two key
// identifiers. Another extension is not read. By RFC 5280 section 4.2 a critical one that is
// not processed is refused, so only the three can be critical.
function readExtensions(field, rsa) {
  const list = elements(only(field.content, 0x30));
  assert(list.length > 0);
  const found = new Set();
  let ca = false, limited = false, usage, subjectKey, authorityKey;
  for (const node of list) {
    const [type] = elements(only(node.raw, 0x30));
    objectIdentifier(type);
    const identifier = rawHex(type);
    assert(!found.has(identifier));
    found.add(identifier);
    const {critical, value} = extension([node], identifier);
    assert(!critical || PROCESSED.includes(identifier));
    if (identifier === BASIC_CONSTRAINTS) {
      const [flag, pathLength, ...rest] = elements(only(value, 0x30));
      assert(rest.length === 0 && (!flag || rawHex(flag) === '0101ff'));
      assert(!pathLength || pathLength.tag === 0x02 && integer(pathLength) >= 0n);
      ca = flag !== undefined;
    } else if (identifier === KEY_USAGE) {
      usage = only(value, 0x03);
      checkBits(usage);
      assert(endsWithOne(usage));
    } else if (identifier === EXTENDED_KEY_USAGE) {
      const purposes = elements(only(value, 0x30));
      assert(purposes.length > 0);
      purposes.forEach(objectIdentifier);
      limited = critical;
    } else if (rsa && identifier === SUBJECT_KEY_IDENTIFIER) {
      subjectKey = only(value, 0x04);
      assert(subjectKey.length > 0);
    } else if (rsa && identifier === AUTHORITY_KEY_IDENTIFIER) {
      authorityKey = only(only(value, 0x30), 0x80);
      assert(authorityKey.length > 0);
    } else {
      check(!type.content.toString('hex').startsWith('551d'), 'extension',
        () => 'certificate-extension');
    }
  }
  // Without a key usage extension the key may sign certificates; with one, bit 5 decides. The
  // purposes of a root are not applied, so by a rule of this component a root that has
  // critical ones is refused.
  return {signsCertificates: ca && !limited && (!usage || (usage[1] & 0x04) !== 0),
    subjectKey, authorityKey};
}

// The public key: ML-DSA-87, or the modulus and the exponent for RSA. Under the exponent 1 anyone can
// compute a signature that verifies. RFC 8017 section 3.1 gives the limits.
function checkKey(key, rsa) {
  if (!rsa) return assert(rawHex(key).startsWith(ML_DSA_87_KEY));
  const [algorithm, bits, ...rest] = elements(only(key.raw, 0x30));
  assert(rawHex(algorithm) === RSA_KEY && bits.tag === 0x03 && bits.content[0] === 0);
  const numbers = elements(only(bits.content.subarray(1), 0x30));
  assert(rest.length === 0 && numbers.length === 2);
  assert(numbers.every(number => number.tag === 0x02));
  const [modulus, exponent] = numbers.map(integer);
  assert(exponent % 2n === 1n && exponent >= 3n && exponent < modulus);
}

// Reads a whole certificate, so that no part of it is left to the certificate parser of one
// implementation. Its own signature is not verified here.
export function certificateForm(bytes, {rsa = false} = {}) {
  const signing = rsa ? SHA256_WITH_RSA : ML_DSA_87;
  const [signed, algorithm, signature, ...more] = elements(only(bytes, 0x30));
  assert(signed.tag === 0x30 && rawHex(algorithm) === signing && more.length === 0);
  assert(signature.tag === 0x03 && signature.content[0] === 0);
  const [version, serialNumber, inner, issuer, period, subject, key, ...others] =
    elements(signed.content);
  assert(rawHex(version) === 'a003020102' && serialNumber.tag === 0x02);
  integer(serialNumber);
  assert.equal(rawHex(inner), signing);
  checkName(issuer);
  const [notBefore, notAfter, ...rest] = elements(only(period.raw, 0x30));
  assert.equal(rest.length, 0);
  checkName(subject);
  checkKey(key, rsa);
  let previous = -1;
  let extensions = {signsCertificates: false};
  for (const field of others) {
    const rank = [0x81, 0x82, 0xa3].indexOf(field.tag);
    assert(rank > previous);
    previous = rank;
    if (rank === 2) extensions = readExtensions(field, rsa);
    else checkBits(field.content);
  }
  return {issuer: issuer.raw, serialNumber: serialNumber.raw, subject: subject.raw,
    validity: {notBefore: certificateTime(notBefore), notAfter: certificateTime(notAfter)},
    afterKey: Buffer.concat(others.map(node => node.raw)), ...extensions,
    signed: signed.raw, signature: signature.content.subarray(1), publicKey: key.raw};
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
// what follows the public key in the signed fields. Of the other extensions only the basic
// constraints can be critical; the rest have an identifier and a value, and are not read.
// The rule of RFC 9881 on the key usage is not for an RSA signer.
export function checkPurpose(afterPublicKey, {rsa = false} = {}) {
  let list;
  try {
    const fields = elements(afterPublicKey).filter(node => node.tag === 0xa3);
    assert(fields.length === 1);
    list = elements(only(fields[0].content, 0x30));
    const {critical, value} = extension(list, EXTENDED_KEY_USAGE);
    assert(critical && only(only(value, 0x30), 0x06).toString('hex') === TIMESTAMPING);
    for (const node of list) {
      const [type, ...parts] = elements(node.content);
      objectIdentifier(type);
      assert(PROCESSED.includes(rawHex(type)) || parts.length === 1);
    }
  } catch {
    throw new Error('certificate purpose');
  }
  try {
    const usage = extension(list, KEY_USAGE);
    if (!usage) return;
    const bits = only(usage.value, 0x03);
    const [unused, first, second] = bits;
    assert(unused <= 7 && (bits.at(-1) & (1 << unused) - 1) === 0 && endsWithOne(bits));
    assert((first & 0xc0) !== 0);
    // RFC 9881 section 5: no keyEncipherment, dataEncipherment, keyAgreement, encipherOnly or
    // decipherOnly
    assert(rsa || (first & 0x39) === 0 && (second & 0x80) === 0);
    // RFC 5280 sections 4.2.1.3 and 4.2.1.9: keyCertSign only with the CA flag
    if ((first & 0x04) === 0) return;
    const [flag] = elements(only(extension(list, BASIC_CONSTRAINTS).value, 0x30));
    assert.equal(rawHex(flag), '0101ff');
  } catch {
    throw new Error('certificate key usage');
  }
}

// The attributes are a map from the type to the content of the value set. RFC 5652 section 11.3
// and RFC 6211 section 2 require one value in these. The other types with such a rule are the
// ones whose value the readers compare as a whole.
export function checkValueCounts(attributes) {
  for (const type of [SIGNING_TIME, ...ALGORITHM_PROTECTION])
    if (attributes.has(type)) assert.equal(elements(attributes.get(type)).length, 1);
}

// RFC 6211 section 3.1 compares the attribute with the two algorithms of SignerInfo. Absent and
// NULL parameters are the same for the digest algorithm. By a rule of this component they are
// not for the signature algorithm, whose content must have the same bytes.
export function checkAlgorithmProtection(attributes, digestAlgorithm, signatureAlgorithm) {
  const withoutNull = ({content}) => {
    const [algorithm, ...parameters] = elements(content).map(rawHex);
    return [algorithm, ...parameters.length === 1 && parameters[0] === '0500' ? [] : parameters];
  };
  for (const type of ALGORITHM_PROTECTION) {
    if (!attributes.has(type)) continue;
    const [statedDigest, statedSignature] = open({content: only(attributes.get(type), 0x30)}, 0x30, 0xa1);
    assert(same(withoutNull(statedDigest), withoutNull(digestAlgorithm)));
    assert(statedSignature.content.equals(signatureAlgorithm.content));
  }
}

// The certificate and the name in SignerInfo are not signed, but this attribute is. It must
// hold one ESSCertIDv2 of RFC 5035 without policies and without a stated hash algorithm,
// which then is SHA-256. The issuer and the serial number in it are optional. The first
// version of the attribute must be absent, because this reader does not compare it.
function checkIdentifier(attributes, certificate, {issuer, serialNumber}) {
  const attribute = attributes.get(SIGNING_CERTIFICATE_V2);
  const first = attributes.has(SIGNING_CERTIFICATE);
  check(attribute, 'no certificate identifier', () => first && 'signing-certificate-v1');
  check(!first, 'certificate identifier form', () => 'signing-certificate-v1');
  let hash, name, issuerName, serial;
  named('certificate identifier form', () => {
    const [identifiers, ...policies] = elements(only(attribute, 0x30));
    assert(identifiers.tag === 0x30);
    const list = elements(identifiers.content);
    check(policies.length === 0 && hasTags(list, 0x30), 'one identifier',
      () => list.length > 0 && list.every(node => node.tag === 0x30) &&
        (policies.length === 0 || hasTags(policies, 0x30)) && 'more-certificate-identifiers');
    const parts = elements(list[0].content);
    [hash, name] = parts;
    // DER leaves out the default, which is SHA-256.
    check(hash.tag !== 0x30, 'hash algorithm', () => {
      const [algorithm] = elements(hash.content);
      objectIdentifier(algorithm);
      return parts[1].tag === 0x04 && rawHex(algorithm) !== '0609608648016503040201' &&
        'certificate-identifier-hash';
    });
    assert(hash.tag === 0x04 && parts.length <= 2);
    if (name) {
      assert(name.tag === 0x30);
      const [names, number, ...rest] = elements(name.content);
      assert(names.tag === 0x30 && number.tag === 0x02 && rest.length === 0);
      issuerName = only(names.content, 0xa4);
      serial = number.raw;
    }
  });
  assert(hash.content.toString('hex') === digest('sha256', certificate.raw),
    'identifier of another certificate');
  assert(!name || issuerName.equals(issuer) && serial.equals(serialNumber),
    'name in the certificate identifier');
}

// RFC 3161 section 2.4.2: a fraction must not end in zero, and midnight is 000000 of
// the next day. No token has a time in the year 0000. Date.parse moves an hour of 24 and a day such as February 30 forward, so
// the result must give the same text again. A second of 60 is refused. A part below one
// microsecond is rounded up, so the result is never earlier than the stated time.
export function timeMicros(text) {
  const parts = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)(?:\.(\d*[1-9]))?Z$/.exec(text);
  assert(parts, 'genTime');
  const [, year, month, day, hour, minute, second, fraction = ''] = parts;
  assert(year !== '0000', 'genTime');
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
  // A negative accuracy would put the latest time before genTime.
  if (policyAccuracyMicros !== null && !(Number.isInteger(policyAccuracyMicros) && policyAccuracyMicros >= 0))
    throw new TypeError('A configured accuracy is a nonnegative integer of microseconds');
  const accuracy = accuracyMicros ?? policyAccuracyMicros;
  return accuracy === null ? null : genTimeMicros + BigInt(accuracy);
}

// A deadline or another stated time: UTC, such as 2026-12-02T00:00:00Z, with at most six digits
// of a second. Any other text is an error of the caller, not a time that is read in some other way.
export function utcMicros(text) {
  const parts = typeof text === 'string' && /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,6}))?Z$/.exec(text);
  const whole = parts ? Date.parse(`${parts[1]}Z`) : NaN;
  if (Number.isNaN(whole) || new Date(whole).toISOString() !== `${parts[1]}.000Z`)
    throw new TypeError('A time in UTC with at most six digits of a second is required');
  return BigInt(whole) * 1000n + BigInt((parts[2] ?? '').padEnd(6, '0'));
}

export const isBefore = (latest, deadline) => latest !== null && latest < utcMicros(deadline);

// Whether the token can only have been created while both of its certificates were valid:
// genTime is not before notBefore, and the latest time is not after notAfter. RFC 5280
// includes both ends. That this holds for the certificates of the TSA is a rule of this
// component. It does not compare the certificates with the present time.
export function withinValidity(result, policyAccuracyMicros = null) {
  const latest = latestTime(result, policyAccuracyMicros);
  return latest !== null && result.validity.every(({notBefore, notAfter}) =>
    notBefore <= result.genTimeMicros && latest <= notAfter);
}

// The limits in the fields of a token. Each function gets elements that the reader refuses, and
// gives the name of the limit or another value.
const tagsOf = list => list.map(node => node.tag.toString(16)).join();
const signedDataLimit = list => new Map([['2,31,30,31', 'no-certificates'],
  ['2,31,30,a1,31', 'no-certificates'], ['2,31,30,a0,a1,31', 'crls']]).get(tagsOf(list));

// RFC 3161 allows only signatures of the TSA, so all must name one signer.
function signerInfosLimit(list) {
  const [first, ...others] = list.map(node => elements(only(node.raw, 0x30))[1].raw);
  return others.length > 0 && others.every(name => name.equals(first)) && 'more-signer-infos';
}

function signerInfoLimit(list) {
  // RFC 5652 section 5.3: version 3 for a key identifier
  if (/^2,80,30,a0,30,4(?:,a1)?$/.test(tagsOf(list)))
    return rawHex(list[0]) === '020103' && 'signer-key-identifier';
  return tagsOf(list) === '2,30,30,a0,30,4,a1' && 'unsigned-attributes';
}

function algorithmLimit(digestAlgorithm, signatureAlgorithm) {
  const [stated, signing] = [digestAlgorithm, signatureAlgorithm].map(rawHex);
  if (signing !== ML_DSA_87)
    return OTHER_ML_DSA.get(signing).includes(stated) && 'signature-algorithm';
  return [SHA3_512, SHAKE256].includes(stated) && 'digest-algorithm';
}

// DER leaves out an ordering of FALSE. A critical extension that is not read must be refused, so
// it is no limit.
function tstInfoLimit(list) {
  if (!/^2,6,30,2,18(?:,30)?(?:,1)?(?:,2)?(?:,a0)?(?:,a1)?$/.test(tagsOf(list))) return undefined;
  const [ordering, tsa, extensions] =
    [0x01, 0xa0, 0xa1].map(tag => list.find(node => node.tag === tag));
  if (ordering && rawHex(ordering) !== '0101ff') return undefined;
  if (extensions) {
    const each = elements(extensions.content);
    if (each.length === 0 ||
      !each.every(node => hasTags(elements(only(node.raw, 0x30)), 0x06, 0x04))) return undefined;
  }
  return ordering ? 'ordering' : tsa ? 'tsa' : extensions ? 'extensions' : 'no-nonce';
}

function imprintLimit(node) {
  const [algorithm, hash] = open(node, 0x30, 0x04);
  return hash.content.length === 64 &&
    [SHA3_512, '300d06096086480165030402030500'].includes(rawHex(algorithm)) && 'imprint-algorithm';
}

// Reads the synthetic tokens of this package for its tests. It is not a general RFC 3161
// verifier. It does not read requests, policies, serial numbers, the nonce value, the set of
// digest algorithms beyond their OID encoding, or the values of signed attributes other than content-type,
// message-digest, the certificate identifier and the algorithm protection. It returns the
// signer certificate, and the validity periods of this certificate and of the root in this
// order, which the caller applies with withinValidity. The error can name one of the limits: one
// before no-nonce says nothing about the signature, and from there on the signature has verified.
export function checkFixedToken(token, coveredBytes, anchorBytes) {
  const [contentInfo, ...trailing] = elements(token);
  assert.equal(trailing.length, 0, 'trailing token bytes');
  assert.equal(contentInfo?.tag, 0x30, 'DER structure');
  const [contentType, wrapped] = open(contentInfo, 0x06, 0xa0);
  assert.equal(rawHex(contentType), '06092a864886f70d010702', 'signed-data');
  const [signedData] = open(wrapped, 0x30);
  const dataParts = elements(signedData.content);
  check(hasTags(dataParts, 0x02, 0x31, 0x30, 0xa0, 0x31), 'DER structure',
    () => signedDataLimit(dataParts));
  const [dataVersion, digestAlgorithms, encapsulated, certificates, signerInfos] = dataParts;
  // RFC 5652 section 5.1: 3 for content that is not id-data
  assert.equal(rawHex(dataVersion), '020103', 'signed data version');
  named('DER structure', () => checkDigestIdentifiers(digestAlgorithms.content));
  const [eContentType, eContent] = open(encapsulated, 0x06, 0xa0);
  assert.equal(rawHex(eContentType), TST_INFO, 'eContentType');
  const [{content: info}] = open(eContent, 0x04);
  const certificateNodes = elements(certificates.content);
  check(hasTags(certificateNodes, 0x30), 'DER structure', () => certificateNodes.length === 0 ?
    'no-certificates' : certificateNodes.every(node => node.tag === 0x30) && 'more-certificates');
  const [certificateNode] = certificateNodes;
  const signerNodes = elements(signerInfos.content);
  check(hasTags(signerNodes, 0x30), 'DER structure', () => signerInfosLimit(signerNodes));
  const signerParts = elements(signerNodes[0].content);
  check(hasTags(signerParts, 0x02, 0x30, 0x30, 0xa0, 0x30, 0x04), 'DER structure',
    () => signerInfoLimit(signerParts));
  const [signerVersion, signerName, digestAlgorithm, signedAttributes, signatureAlgorithm,
    signature] = signerParts;
  // RFC 5652 section 5.3: 1 for a signer named by issuer and serial number
  assert.equal(rawHex(signerVersion), '020101', 'signer version');
  const algorithm = () => algorithmLimit(digestAlgorithm, signatureAlgorithm);
  check(rawHex(digestAlgorithm) === SHA512, 'digest algorithm', algorithm);
  check(rawHex(signatureAlgorithm) === ML_DSA_87, 'signature algorithm', algorithm);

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
    named('DER structure', () => objectIdentifier(type));
    return [rawHex(type), values.content];
  }));
  assert.equal(attributes.size, attributeNodes.length, 'repeated attribute');
  assert(inOrder(attributeNodes), 'attribute order');
  assert.equal(attributes.get('06092a864886f70d010903')?.toString('hex'), TST_INFO,
    'content-type attribute');
  assert.equal(attributes.get('06092a864886f70d010904')?.toString('hex'),
    '0440' + digest('sha512', info), 'message digest');
  checkIdentifier(attributes, certificateNode, signerForm);
  named('attribute values', () => checkValueCounts(attributes));
  named('algorithm protection',
    () => checkAlgorithmProtection(attributes, digestAlgorithm, signatureAlgorithm));
  // The readers do not know the type of every attribute, so what is in a value is not checked.
  for (const values of attributes.values())
    assert(inOrder(named('attribute values', () => elements(values))), 'attribute order');
  checkPurpose(signerForm.afterKey);
  // RFC 5652 section 5.4: the signed bytes carry the SET OF tag, not [0].
  const signedBytes = Buffer.from(signedAttributes.raw);
  signedBytes[0] = 0x31;
  assert(verify(null, signedBytes, signer.publicKey, signature.content), 'CMS signature');

  const [tstInfo] = open({content: info}, 0x30);
  const fields = elements(tstInfo.content);
  const hasAccuracy = fields[5]?.tag === 0x30;
  check(hasTags(fields, 0x02, 0x06, 0x30, 0x02, 0x18, ...(hasAccuracy ? [0x30] : []), 0x02),
    'DER structure', () => tstInfoLimit(fields));
  const [infoVersion, policy, messageImprint, serialNumber, genTime, accuracy] = fields;
  // RFC 3161 section 2.4.2 defines only version 1.
  assert.equal(rawHex(infoVersion), '020101', 'TSTInfo version');
  // RFC 3161 section 2.4.2 requires DER, and gives the two numbers no sign and no size.
  named('DER structure', () => {
    objectIdentifier(policy);
    integer(serialNumber);
    integer(fields.at(-1));
  });
  check(rawHex(messageImprint) === '304f' + SHA512 + '0440' + digest('sha512', coveredBytes),
    'message imprint', () => imprintLimit(messageImprint));
  // Node's ascii decoder clears the high bit of each byte; latin1 keeps it.
  const text = genTime.content.toString('latin1');
  return {genTime: text, genTimeMicros: timeMicros(text),
    accuracyMicros: hasAccuracy ? statedAccuracy(accuracy) : null,
    signer, validity: [signerForm.validity, rootForm.validity]};
}
