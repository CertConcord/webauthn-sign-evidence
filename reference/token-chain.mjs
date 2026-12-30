// Shared by the tests that decide on chains of timestamp tokens.
import assert from 'node:assert/strict';
import {X509Certificate} from 'node:crypto';
import {readTokenRenewalRecord} from './covered-record.mjs';
import {checkFixedToken, elements, integer, isBefore, latestTime, limits, objectIdentifier, open, withinValidity} from './fixed-timestamp-token.mjs';

// Example decision on a chain of ML-DSA-87 timestamp tokens. The first token covers the
// record. Each later token covers a renewal record with the token before it and the root of
// that token. The caller supplies the trust anchors, the deadline of the first token and the
// validation time. The whole chain decides: one step that fails leaves the record not
// covered. result is 'counts' or the name of the first rule that fails, and latest is the
// latest time of the first token, if that token was verified. revocations is what the caller
// knows about revoked TSA certificates; without it nothing is checked for revocation. unread is
// true if the chain stops at a token whose first failing rule is a limit of the reader. It is no
// result: the token can be valid or false, and nothing counts because of it.
export const tokenChain = input => chainResultOf(input);

// tokenChain for a caller that has already read the facts with revocationsAt at this validation
// time: they are not read again, and input.revocations is not used.
export const tokenChainWithFacts = (input, facts) => chainResultOf(input, facts);

function chainResultOf(input, facts) {
  // Read once, and before anything else of the input.
  const {validationTime} = input;
  if (!isValidationTime(validationTime))
    return {result: 'validation-time-form', latest: undefined, unread: false};
  const seen = {};
  return {result: decide(input, validationTime, seen, facts), latest: seen.latest, unread: seen.unread === true};
}

// The evidence with a record that the caller has read, which is not read a second time.
export const withRecord = (evidence, record) => ({...Object.fromEntries(Object.keys(evidence)
  .filter(name => name !== 'record').map(name => [name, evidence[name]])), record});

// The input of tokenChain from the evidence of a case: names of tokens, records and roots in
// a vector. named has the bytes of the records that other files hold.
export function chainInput(vector, evidence, named) {
  if (evidence === undefined) return undefined;
  const base64 = value => Buffer.from(value, 'base64');
  const record = name => named[name] ?? base64(vector.recordsBase64[name]);
  const root = name => base64(vector.rootsDerBase64[name]);
  return {record: record(evidence.record), lastRoot: root(evidence.root),
    trusted: evidence.trusted.map(root), chain: evidence.chain.map(link => ({
      token: base64(vector.tokens[link.token].tokenDerBase64),
      ...(link.record && {record: record(link.record)})}))};
}

// The facts of a case, with the certificates that they name in the vector.
export const revocationInput = (vector, facts) => !Array.isArray(facts) ? facts :
  facts.map(fact => typeof fact?.certificate !== 'string' ? fact :
    {...fact, certificate: Buffer.from(vector.certificatesDerBase64[fact.certificate], 'base64')});

const factMembers = ['certificate', 'revokedAt', 'reason', 'invalidityDate'];
const ML_DSA_87 = '608648016503040313', RSA_KEYS = ['2a864886f70d010101', '2a864886f70d01010a'];

// The public key in a certificate, read from its bytes, because Node.js cannot use every key that a
// revoked certificate can have: all its bits and, for rsaEncryption and id-RSASSA-PSS, the modulus.
// It throws for a key of ML-DSA-87 or RSA that does not have the form of its algorithm. For every key the
// algorithm is an identifier and at most one element, and at most seven bits are unused.
function keyOf(certificate) {
  const [{content}] = elements(certificate), [signed] = elements(content), fields = elements(signed.content);
  const [algorithm, {content: bits}] = open(fields[fields[0].tag === 0xa0 ? 6 : 5], 0x30, 0x03);
  const [identifier, ...parameters] = elements(algorithm.content);
  objectIdentifier(identifier);
  assert(parameters.length <= 1 && bits[0] <= 7);
  const name = identifier.content.toString('hex');
  if (name === ML_DSA_87) assert(bits[0] === 0 && bits.length === 1 + 2592);
  if (!RSA_KEYS.includes(name)) return {bits};
  assert.equal(bits[0], 0);
  const [list] = open({content: bits.subarray(1)}, 0x30), numbers = open(list, 0x02, 0x02);
  assert(numbers.every(number => integer(number) > 0n));
  return {bits, modulus: numbers[0].content};
}

// Equal bits are one key under any identifier. The factors of an RSA modulus give the private key for
// every exponent that has one, so the exponent does not matter.
const sameKey = (key, other) => key.bits.equals(other.bits) ||
  key.modulus !== undefined && other.modulus !== undefined && key.modulus.equals(other.modulus);

// A time such as 2026-12-02T00:00:00Z, with a year of four digits. Such texts sort by time.
function wholeSecond(text) {
  if (typeof text !== 'string' || text.length !== 20 || new Date(text).toISOString() !== text.replace('Z', '.000Z'))
    throw new TypeError('A time in whole seconds of UTC is required');
  return text;
}

// A validation time has this form too. Every caller checks it before its other rules.
export function isValidationTime(value) {
  try {
    wholeSecond(value);
    return true;
  } catch {
    return false;
  }
}

// The facts that apply at the validation time. A fact has the DER certificate, the time of
// its revocation and, if known, the reason code and the invalidity date of RFC 5280. Its limit
// is the earlier of the two times. The caller answers for the facts: no CRL or OCSP
// response is read here. Another form throws, and so does a validation time of another form,
// also without any fact: no fact could be compared with it.
export function revocationsAt(validationTime, facts = []) {
  if (!isValidationTime(validationTime))
    throw new TypeError('The validation time of the revocations is not in whole seconds of UTC');
  if (!Array.isArray(facts)) throw new TypeError('The revocations are no array');
  // By index, so that a hole is a missing fact, which map would leave out without a word.
  return Array.from({length: facts.length}, (_, at) => {
    const fact = facts[at];
    if (Object.keys(fact).some(name => !factMembers.includes(name)))
      throw new TypeError('Unknown member of a revocation');
    const {reason, invalidityDate, revokedAt} = fact;
    const given = fact.certificate;  // Read once, so that the bytes parsed are the bytes compared.
    const certificate = new X509Certificate(given);
    if (!certificate.raw.equals(given)) throw new TypeError('Not one certificate');
    // 7 is not assigned, and 8 takes a certificate off a list.
    if (reason !== undefined && ![0, 1, 2, 3, 4, 5, 6, 9, 10].includes(reason))
      throw new TypeError('Not the reason code of a revocation');
    const limits = [revokedAt, ...(invalidityDate === undefined ? [] : [invalidityDate])].map(wholeSecond);
    return {certificate, key: keyOf(certificate.raw), limit: limits.sort()[0], keepsEarlierTokens: [0, 3, 4, 5].includes(reason)};
  }).filter(({limit}) => Date.parse(limit) <= Date.parse(validationTime));
}

// With the stated reasons 0, 3, 4 and 5 the tokens under this certificate from before the
// limit stay valid (RFC 3161 section 4).
export const isAfterRevocation = (facts, signer, latest) => facts.some(fact =>
  fact.keepsEarlierTokens && fact.certificate.raw.equals(signer.raw) && !isBefore(latest, fact.limit));

// With any other reason, or none, every token under the same key needs a renewal before each
// of these limits, whichever certificate it names.
export const renewalLimits = (facts, signer) => facts.filter(fact =>
  !fact.keepsEarlierTokens && sameKey(fact.key, keyOf(signer.raw))).map(({limit}) => limit);

// Calls read once, at the first use, so that an error comes from the rule that needs the value.
const readOnce = read => {
  let held;
  return () => (held ??= {value: read()}).value;
};

function decide({record, chain, lastRoot, trusted, deadline, revocations}, validationTime, seen, facts) {
  try {
    facts ??= revocationsAt(validationTime, revocations);
  } catch {
    return 'revocation-form';
  }
  if (chain.length === 0) return 'no-token';
  // The reads by index below would also take an object with a length.
  if (!Array.isArray(chain)) throw new TypeError('The chain is no array');
  // Each link and each member of it is read once, and only when a rule needs it: its record names
  // the root and is what its token covers.
  const links = Array.from({length: chain.length}, (_, at) => {
    const link = readOnce(() => chain[at]);
    const token = readOnce(() => link().token), covered = readOnce(() => link().record);
    return {get token() { return token(); }, get record() { return covered(); }};
  });
  let renewals;
  try {
    renewals = links.slice(1).map(link => readTokenRenewalRecord(link.record));
  } catch {
    return 'renewal-record';
  }
  if (!renewals.every(({token}, index) => token.equals(links[index].token)))
    return 'token-not-covered';
  const roots = [...renewals.map(renewal => renewal.root), lastRoot];
  // Each anchor is read once, for all roots, and only if the anchors before it do not match.
  if (!Array.isArray(trusted)) throw new TypeError('The trusted roots are no array');
  const anchors = Array.from({length: trusted.length}, (_, at) => readOnce(() => trusted[at]));
  if (!roots.every(named => anchors.some((anchor, at) => at in trusted && anchor().equals(named))))  // Not a hole.
    return 'root-not-trusted';
  let previous;
  const times = [];
  for (const [index, {token, record: covered}] of links.entries()) {
    let time;
    try {
      time = checkFixedToken(token, index === 0 ? record : covered, roots[index]);
    } catch (error) {
      seen.unread = limits.includes(error?.limit);
      return 'token-not-verified';
    }
    if (!withinValidity(time)) return 'outside-its-certificates';
    const latest = latestTime(time);
    if (index === 0) {
      seen.latest = latest;
      if (!isBefore(latest, deadline)) return 'after-the-deadline';
    } else {
      if (!previous.validity.every(({notAfter}) => latest < notAfter)) return 'renewed-too-late';
      if (latest < previous.genTimeMicros) return 'earlier-than-the-renewed-token';
    }
    previous = time;
    times.push(time);
  }
  const at = BigInt(Date.parse(validationTime)) * 1000n;
  if (at < previous.genTimeMicros) return 'before-the-last-token';
  if (!previous.validity.every(({notAfter}) => at <= notAfter)) return 'certificates-ended';
  for (const [index, link] of times.entries()) {
    if (isAfterRevocation(facts, link.signer, latestTime(link))) return 'token-after-revocation';
    const next = times[index + 1];
    if (!renewalLimits(facts, link.signer).every(limit =>
      next && isBefore(latestTime(next), limit))) return 'not-renewed-before-revocation';
  }
  return 'counts';
}
