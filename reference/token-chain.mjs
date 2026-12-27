// Shared by the tests that decide on chains of timestamp tokens; no reference module imports it.
import {X509Certificate} from 'node:crypto';
import {readTokenRenewalRecord} from './covered-record.mjs';
import {checkFixedToken, isBefore, latestTime, limits, withinValidity} from './fixed-timestamp-token.mjs';

// Example decision on a chain of ML-DSA-87 timestamp tokens. The first token covers the
// record. Each later token covers a renewal record with the token before it and the root of
// that token. The caller supplies the trust anchors, the deadline of the first token and the
// validation time. The whole chain decides: one step that fails leaves the record not
// covered. result is 'counts' or the name of the first rule that fails, and latest is the
// latest time of the first token, if that token was verified. revocations is what the caller
// knows about revoked TSA certificates; without it nothing is checked for revocation. unread is
// true if the chain stops at a token whose first failing rule is a limit of the reader. It is no
// result: the token can be valid or false, and nothing counts because of it.
export function tokenChain(input) {
  const seen = {};
  return {result: decide(input, seen), latest: seen.latest, unread: seen.unread === true};
}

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
const keyOf = certificate => certificate.publicKey.export({type: 'spki', format: 'der'});
// A time such as 2026-12-02T00:00:00Z, with a year of four digits. Such texts sort by time.
function wholeSecond(text) {
  if (text.length !== 20 || new Date(text).toISOString() !== text.replace('Z', '.000Z'))
    throw new TypeError('A time in whole seconds of UTC is required');
  return text;
}

// The facts that apply at the validation time. A fact has the DER certificate, the time of
// its revocation and, if known, the reason code and the invalidity date of RFC 5280. Its limit
// is the earlier of the two times. The caller answers for the facts: no CRL or OCSP
// response is read here. Another form throws.
export function revocationsAt(validationTime, facts = []) {
  return facts.map(fact => {
    if (Object.keys(fact).some(name => !factMembers.includes(name)))
      throw new TypeError('Unknown member of a revocation');
    const {reason, invalidityDate, revokedAt} = fact;
    const certificate = new X509Certificate(fact.certificate);
    if (!certificate.raw.equals(fact.certificate)) throw new TypeError('Not one certificate');
    // 7 is not assigned, and 8 takes a certificate off a list.
    if (reason !== undefined && ![0, 1, 2, 3, 4, 5, 6, 9, 10].includes(reason))
      throw new TypeError('Not the reason code of a revocation');
    const limits = [revokedAt, ...(invalidityDate === undefined ? [] : [invalidityDate])].map(wholeSecond);
    return {certificate, limit: limits.sort()[0], keepsEarlierTokens: [0, 3, 4, 5].includes(reason)};
  }).filter(({limit}) => Date.parse(limit) <= Date.parse(validationTime));
}

// With the stated reasons 0, 3, 4 and 5 the tokens under this certificate from before the
// limit stay valid (RFC 3161 section 4).
export const isAfterRevocation = (facts, signer, latest) => facts.some(fact =>
  fact.keepsEarlierTokens && fact.certificate.raw.equals(signer.raw) && !isBefore(latest, fact.limit));

// With any other reason, or none, every token under the same key needs a renewal before each
// of these limits, whichever certificate it names.
export const renewalLimits = (facts, signer) => facts.filter(fact =>
  !fact.keepsEarlierTokens && keyOf(fact.certificate).equals(keyOf(signer))).map(({limit}) => limit);

function decide({record, chain, lastRoot, trusted, deadline, validationTime, revocations}, seen) {
  let facts;
  try {
    facts = revocationsAt(validationTime, revocations);
  } catch {
    return 'revocation-form';
  }
  if (chain.length === 0) return 'no-token';
  let renewals;
  try {
    renewals = chain.slice(1).map(link => readTokenRenewalRecord(link.record));
  } catch {
    return 'renewal-record';
  }
  if (!renewals.every(({token}, index) => token.equals(chain[index].token)))
    return 'token-not-covered';
  const roots = [...renewals.map(renewal => renewal.root), lastRoot];
  if (!roots.every(named => trusted.some(anchor => anchor.equals(named))))
    return 'root-not-trusted';
  let previous;
  const times = [];
  for (const [index, {token, record: covered}] of chain.entries()) {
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
