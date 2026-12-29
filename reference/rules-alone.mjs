// Shared by the tests that evaluate each rule of a caller on its own; no reference module imports it.
// It uses the functions that read tokens and records, and not the decision on a chain.
import assert from 'node:assert/strict';
import {readTokenRenewalRecord} from './covered-record.mjs';
import {checkFixedToken, elements, latestTime, withinValidity} from './fixed-timestamp-token.mjs';
import {revocationsAt} from './token-chain.mjs';

// The result that a case states. The rule of the chain is a member of its own, which is there exactly for
// token-chain. A case that does not state its result in this form is refused. The same rule is in
// tools/second-reader/statements.py, which also checks the names.
export function statedResult(item) {
  const {expected, chainRule} = item, named = Object.hasOwn(item, 'chainRule');
  const word = value => typeof value === 'string' && value !== '' && !value.includes(' ');
  assert(word(expected) && named === (expected === 'token-chain') && (!named || word(chainRule)),
    'No result in the form of the vector');
  return named ? `${expected} ${chainRule}` : expected;
}

export const micros = text => BigInt(Date.parse(text)) * 1000n;
export const attempt = read => {
  try {
    return read();
  } catch {
    return undefined;
  }
};

// The names of the key in a certificate that is read without an error: its bits and, for the two RSA
// identifiers, its modulus. This does not use the comparison of the callers. Two certificates have the same
// key if they have a name in common.
export function keyNames({raw}) {
  const [signed] = elements(elements(raw)[0].content);
  const [,,,,, key] = elements(signed.content).filter(({tag}) => tag !== 0xa0);
  const [algorithm, bits] = elements(key.content), names = ['bits ' + bits.content.toString('hex')];
  if (/^06092a864886f70d0101(?:01|0a)/.test(algorithm.content.toString('hex')))
    names.push('modulus ' + elements(elements(bits.content.subarray(1))[0].content)[0].content.toString('hex'));
  return names;
}
export const haveOneKey = (names, others) => names.some(name => others.includes(name));

// What the reading functions of the reference give for the evidence. A renewal record that they do
// not read is undefined, and so is the root that it would name. A token that they refuse is null,
// and one whose root is not known is undefined.
export function readChain({record, chain, lastRoot}) {
  const renewals = chain.slice(1).map(link => attempt(() => readTokenRenewalRecord(link.record)));
  const roots = [...renewals.map(renewal => renewal?.root), lastRoot];
  return {renewals, roots, tokens: chain.map((link, index) => {
    if (roots[index] === undefined) return undefined;
    const time = attempt(() => checkFixedToken(link.token, index === 0 ? record : link.record, roots[index])) ?? null;
    return time && {genTime: time.genTimeMicros, latest: latestTime(time), within: withinValidity(time),
      end: time.validity.map(({notAfter}) => notAfter).reduce((a, b) => a < b ? a : b),
      certificate: time.signer.raw.toString('hex'), key: keyNames(time.signer)};
  })};
}

// The facts that apply at the validation time, or undefined if one has a wrong form.
export const factsAt = (validationTime, revocations) =>
  attempt(() => revocationsAt(validationTime, revocations))?.map(fact => ({limit: micros(fact.limit),
    plain: fact.keepsEarlierTokens, certificate: fact.certificate.raw.toString('hex'), key: keyNames(fact.certificate)}));

// The rules for a chain in the order of the draft, each with whether it holds. The form of the facts is
// not among them, because its place depends on the caller. A rule that needs what is not known is undefined.
export function chainRules({renewals, roots, tokens}, {chain, trusted}, validationTime, facts, deadline) {
  const at = micros(validationTime), last = tokens.at(-1);
  const given = (values, rule) => values.some(value => value === undefined || value === null) ? undefined : rule(...values);
  return [
    ['no-token', chain.length > 0],
    ['renewal-record', !renewals.includes(undefined)],
    ['token-not-covered', !renewals.some((renewal, index) => renewal && !renewal.token.equals(chain[index].token))],
    ['root-not-trusted', !roots.some(root => root && !trusted.some(anchor => anchor.equals(root)))],
    ...tokens.flatMap((token, index) => {
      const before = tokens[index - 1];
      return [
        ['token-not-verified', token !== null],
        ['outside-its-certificates', given([token], ({within}) => within)],
        ...(index === 0 ? [['after-the-deadline', given([token], ({latest}) => latest < deadline)]] : [
          ['renewed-too-late', given([token, before], ({latest}, {end}) => latest < end)],
          ['earlier-than-the-renewed-token', given([token, before], ({latest}, {genTime}) => latest >= genTime)]]),
      ];
    }),
    ['before-the-last-token', given([last], ({genTime}) => at >= genTime)],
    ['certificates-ended', given([last], ({end}) => at <= end)],
    ...tokens.flatMap((token, index) => [
      ['token-after-revocation', given([token, facts], () => facts.every(({plain, certificate, limit}) =>
        !plain || certificate !== token.certificate || token.latest < limit))],
      ['not-renewed-before-revocation', given([token, facts, index + 1 < tokens.length ? tokens[index + 1] : 'none'],
        (_, list, next) => list.every(({plain, key, limit}) => plain || !haveOneKey(key, token.key) || next?.latest < limit))],
    ]),
  ];
}

export const failing = rules => rules.filter(([, holds]) => holds === false).map(([name]) => name);
