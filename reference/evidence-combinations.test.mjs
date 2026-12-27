import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {readTokenRenewalRecord} from './covered-record.mjs';
import {combinationsOf, holder, recordsOf} from './evidence-combinations.mjs';
import {checkFixedToken, latestTime, withinValidity} from './fixed-timestamp-token.mjs';
import {jwsSignatureAt, renewalContents} from './jws-signature.mjs';
import {revocationsAt} from './token-chain.mjs';

const vector = JSON.parse(readFileSync(
  new URL('../vectors/jws-signature-beside-the-rsa-token.json', import.meta.url), 'utf8'));
const micros = text => BigInt(Date.parse(text)) * 1000n;
const attempt = read => {
  try {
    return read();
  } catch {
    return undefined;
  }
};
const spki = certificate => certificate.publicKey.export({type: 'spki', format: 'der'}).toString('hex');

// What the reading functions of the reference give for the evidence. A renewal record that they do
// not read is undefined, and so is the root that it would name. A token that they refuse is null,
// and one whose root is not known is undefined.
function read({record, chain, lastRoot}) {
  const renewals = chain.slice(1).map(link => attempt(() => readTokenRenewalRecord(link.record)));
  const roots = [...renewals.map(renewal => renewal?.root), lastRoot];
  return {held: renewalContents(record, holder.snapshot), renewals, roots,
    tokens: chain.map((link, index) => {
      if (roots[index] === undefined) return undefined;
      const time = attempt(() => checkFixedToken(link.token, index === 0 ? record : link.record, roots[index])) ?? null;
      return time && {genTime: time.genTimeMicros, latest: latestTime(time), within: withinValidity(time),
        end: time.validity.map(({notAfter}) => notAfter).reduce((a, b) => a < b ? a : b),
        certificate: time.signer.raw.toString('hex'), key: spki(time.signer)};
    })};
}

// Every rule of the caller after the verification of the JWS, in the order of the draft, each
// evaluated on its own. Returns the names of those that fail; the first is the result. A rule that
// needs what is not known is undefined and not among them.
function rulesThatFail({held, renewals, roots, tokens}, {evidence, validationTime, revocations, deadline}) {
  const {chain, trusted} = evidence;
  const at = micros(validationTime), last = tokens.at(-1);
  const given = (values, rule) => values.some(value => value === undefined || value === null) ? undefined : rule(...values);
  const facts = attempt(() => revocationsAt(validationTime, revocations))?.map(fact => ({limit: micros(fact.limit),
    plain: fact.keepsEarlierTokens, certificate: fact.certificate.raw.toString('hex'), key: spki(fact.certificate)}));
  const rules = [
    ['snapshot-not-covered', held.snapshot?.equals(holder.snapshot) === true],
    ['jws-key-not-covered', held.jwsKey?.equals(holder.jwsKey) === true],
    ['revocation-form', facts !== undefined],
    ['no-token', chain.length > 0],
    ['renewal-record', !renewals.includes(undefined)],
    ['token-not-covered', !renewals.some((renewal, index) => renewal && !renewal.token.equals(chain[index].token))],
    ['root-not-trusted', !roots.some(root => root && !trusted.some(anchor => anchor.equals(root)))],
    ...tokens.flatMap((token, index) => {
      const before = tokens[index - 1];
      return [
        ['token-not-verified', token !== null],
        ['outside-its-certificates', given([token], ({within}) => within)],
        ...(index === 0 ? [['after-the-deadline', given([token], ({latest}) => latest < micros(deadline))]] : [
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
        (_, list, next) => list.every(({plain, key, limit}) => plain || key !== token.key || next?.latest < limit))],
    ]),
  ];
  return rules.filter(([, holds]) => holds === false).map(([name]) => name);
}

const together = new Set();
for (const {id, vector: file, record, results, sha256} of vector.combinations)
  test('every combination has the first rule that fails: ' + id, () => {
    const found = [], counts = {};
    let evidence, seen, two = 0, several = 0;
    for (const input of combinationsOf(file, record)) {
      if (input.evidence !== evidence) seen = read(evidence = input.evidence);
      const result = jwsSignatureAt(input);
      const failing = rulesThatFail(seen, input);
      assert.equal(result, failing[0] ?? 'counts', `combination ${found.length} of ${id}, from 0`);
      if (failing.length >= 2) two++;
      if (failing.length >= 3) several++;
      for (const other of failing.slice(1)) if (other !== result) together.add(result + ' ' + other);
      found.push(result);
      counts[result] = (counts[result] ?? 0) + 1;
    }
    assert.deepEqual(counts, results);
    if (results.counts) assert(several > 0, 'three rules');
    if (file.startsWith('jws-signature-beside')) assert(two > found.length / 2, 'two rules in most');
    assert.equal(createHash('sha256').update(found.join('\n')).digest('hex'), sha256);
  });

test('the combinations use every record of one vector and the record that covers the JWS of the other', () => {
  const records = file => vector.combinations.filter(item => item.vector === file).map(({record}) => record);
  assert.deepEqual(records('jws-verification.json'), recordsOf('jws-verification.json'));
  assert.deepEqual(records('jws-signature-at-a-validation-time.json'), ['snapshotRootAndJwsKey']);
  assert.deepEqual(records('jws-signature-beside-the-rsa-token.json'), ['original']);
  assert.equal(vector.combinations.length, 17);
});

test('every two rules of the chain that can fail together do so in a combination', () => {
  const names = ['revocation-form', 'no-token', 'renewal-record', 'token-not-covered', 'root-not-trusted',
    'token-not-verified', 'outside-its-certificates', 'after-the-deadline', 'renewed-too-late',
    'earlier-than-the-renewed-token', 'before-the-last-token', 'certificates-ended', 'token-after-revocation',
    'not-renewed-before-revocation'];
  const after = name => names.slice(names.indexOf(name) + 1);
  const never = [
    // A list of facts of a wrong form is refused as a whole and states no revocation.
    ['revocation-form', 'token-after-revocation'], ['revocation-form', 'not-renewed-before-revocation'],
    // Each later rule but that for the roots is about a token.
    ...after('no-token').filter(later => later !== 'root-not-trusted').map(later => ['no-token', later]),
    // Only the first token has the deadline, and a token that is not verified has no time.
    ['token-not-verified', 'after-the-deadline'],
    // A last token within its certificates has its time before their end.
    ['before-the-last-token', 'certificates-ended'],
  ].map(pair => pair.join(' '));
  // The rules for one token come before those for the next, so an earlier token can fail a later rule first.
  const acrossTokens = ['after-the-deadline token-not-verified'];
  const inOrder = names.flatMap(name => after(name).map(later => name + ' ' + later)).filter(pair => !never.includes(pair));
  const seen = [...together].filter(pair => pair.split(' ').every(name => names.includes(name)));
  assert.deepEqual(seen.sort(), [...inOrder, ...acrossTokens].sort());
});
