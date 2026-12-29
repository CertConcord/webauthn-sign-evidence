// Shared by the three tests of the rule pairs, one for each caller, so that they run at the same time.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {combinationsOf, evidenceOf, resultOf, sources} from './caller-combinations.mjs';
import {readCheckpointRecord, readOperationRecord} from './covered-record.mjs';
import {withinValidity} from './fixed-timestamp-token.mjs';
import {renewalContents} from './jws-signature.mjs';
import {restoreSyntheticOuterEvidence} from './outer-evidence.mjs';
import {attempt, chainRules, factsAt, failing, haveOneKey, keyNames, micros, readChain} from './rules-alone.mjs';
import {readFirst, rsaRootOf, snapshot} from './timed-callers.mjs';
import {revocationInput} from './token-chain.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('caller-rule-pairs.json');
const policy = load('log-test-policy.json');
const timed = load('classical-evidence-at-a-validation-time.json');
const operationDeadline = micros(load('operation-record-content.json').operationDeadline);
const digest = value => createHash('sha256').update(value).digest('hex');
const notes = {previous: Buffer.from(policy.previousCheckpointBase64, 'base64'),
  current: Buffer.from(load('log-proof.json').proof.checkpointNoteBase64, 'base64')};

// What the functions that read records, tokens and the RSA response give, once for each input.
const once = read => {
  const kept = new Map();
  return key => {
    if (!kept.has(key)) kept.set(key, read(key));
    return kept.get(key);
  };
};
const chainOf = once(readChain);
const operationOf = once(record => attempt(() => readOperationRecord(record)));
const checkpointsOf = once(record => attempt(() => readCheckpointRecord(record)));
const contentsOf = once(record => renewalContents(record, snapshot));
export const partsOfFirst = (first, root) => ({root: root.raw, genTime: first.genTimeMicros, latest: first.latest,
  within: withinValidity(first), certificate: first.signer.raw.toString('hex'), key: keyNames(first.signer),
  ends: [first.signer, root].map(({validTo}) => micros(validTo))});
const firstOf = once(name => {
  const root = rsaRootOf(name);
  return partsOfFirst(readFirst(restoreSyntheticOuterEvidence(snapshot), root), root);
});

// The rules of each caller in the order of the draft, each evaluated on its own. A rule that needs what is
// not known is undefined. The rule for the revocation of the RSA token has its own name here.
const rulesOf = {
  // A test can give the parts of another first token.
  rsaToken({rsaRoot, parts = firstOf(rsaRoot)}, {evidence, validationTime}, facts) {
    const {root, genTime, latest, within, certificate, key, ends} = parts, at = micros(validationTime);
    const limits = facts?.filter(fact => !fact.plain && haveOneKey(fact.key, key)).map(({limit}) => limit) ?? [];
    const deadline = micros(timed.timestampDeadline);
    const rules = [['revocation-form', facts !== undefined], ['before-the-first-token', at >= genTime],
      ['first-token-outside-its-certificates', within],
      ['rsa-token-after-revocation', facts?.every(fact => !fact.plain || fact.certificate !== certificate || latest < fact.limit)]];
    if (evidence === undefined) {
      const inTime = at < deadline && ends.every(end => at <= end) && limits.length === 0;
      return [...rules, ['no-renewal', inTime ? facts && true : false]];
    }
    const held = contentsOf(evidence.record), chain = chainOf(evidence), [first] = chain.tokens;
    return [...rules, ['snapshot-not-covered', held.snapshot?.equals(snapshot) === true],
      ['root-not-covered', held.root?.equals(root) === true],
      ...chainRules(chain, evidence, validationTime, facts, [deadline, ...limits, ...ends].reduce((a, b) => a < b ? a : b)),
      ['earlier-than-the-first-token', first ? first.latest >= genTime : undefined]];
  },
  operationSignature(run, {evidence, validationTime}, facts) {
    if (evidence === undefined) return [['no-coverage', false], ['revocation-form', facts !== undefined]];
    const held = operationOf(evidence.record), listed = operationOf(sources.operation);
    return [['content-not-covered', held !== undefined && ['signature', 'publicKey', 'content'].every(name => held[name].equals(listed[name]))],
      ['revocation-form', facts !== undefined],
      ...chainRules(chainOf(evidence), evidence, validationTime, facts, operationDeadline)];
  },
  checkpointSignature({signature}, {evidence, validationTime}, facts) {
    if (evidence === undefined) return [['no-coverage', false], ['revocation-form', facts !== undefined]];
    const held = checkpointsOf(evidence.record);
    return [['checkpoint-record', held !== undefined], ['log-key-not-covered', held && held.publicKeyRawHex === policy.publicKeyRawHex],
      ['checkpoint-not-covered', held && held.notes.some(note => note.equals(notes[signature]))],
      ['revocation-form', facts !== undefined],
      ...chainRules(chainOf(evidence), evidence, validationTime, facts, micros(timed.checkpointDeadline))];
  },
};
const shown = names => (names[0] ?? 'counts').replace(/^rsa-/, '');
// The result of a caller by these rules
export const resultByRules = (caller, run, input, facts) => shown(failing(rulesOf[caller](run, input, facts)));

const factsOf = once(revocations => once(validationTime => factsAt(validationTime, revocations)));
const chain = ['no-token', 'renewal-record', 'token-not-covered', 'root-not-trusted', 'token-not-verified', 'outside-its-certificates',
  'after-the-deadline', 'renewed-too-late', 'earlier-than-the-renewed-token', 'before-the-last-token', 'certificates-ended',
  'token-after-revocation', 'not-renewed-before-revocation'];
const revocation = ['token-after-revocation', 'not-renewed-before-revocation'];
const EARLIER = 'earlier-than-the-first-token';
// The rules that a caller has before and after those of the chain, and the pairs that cannot fail together.
// Pairs of two rules of the chain are in the test of the JWS combinations.
const own = {
  rsaToken: {before: ['revocation-form', 'before-the-first-token', 'first-token-outside-its-certificates', 'rsa-token-after-revocation',
    'no-renewal', 'snapshot-not-covered', 'root-not-covered'], after: [EARLIER], never: [
    // A list of facts of a wrong form is refused as a whole and states no revocation.
    ...['rsa-token-after-revocation', ...revocation].map(later => ['revocation-form', later]),
    // This rule applies only without evidence, and every later one needs evidence.
    ...['snapshot-not-covered', 'root-not-covered', ...chain, EARLIER].map(later => ['no-renewal', later]),
    // A chain without a token has no time.
    ['no-token', EARLIER]]},
  operationSignature: {before: ['no-coverage', 'content-not-covered', 'revocation-form'], after: [], never: [
    // Every later rule but the one about the form of the facts needs evidence.
    ...['content-not-covered', ...chain].map(later => ['no-coverage', later]),
    ...revocation.map(later => ['revocation-form', later])]},
  checkpointSignature: {before: ['no-coverage', 'checkpoint-record', 'log-key-not-covered', 'checkpoint-not-covered', 'revocation-form'], after: [], never: [
    ...['checkpoint-record', 'log-key-not-covered', 'checkpoint-not-covered', ...chain].map(later => ['no-coverage', later]),
    // A record that cannot be read has no key and no checkpoint.
    ...['log-key-not-covered', 'checkpoint-not-covered'].map(later => ['checkpoint-record', later]),
    ...revocation.map(later => ['revocation-form', later])]},
};

// All tests of one caller.
export function testCaller(caller) {
  const together = new Set(), runs = vector.runs.filter(run => run.caller === caller);
  for (const {id: _, count, results, sha256, ...run} of runs) {
    const id = Object.values(run).join(' ') + (run.record ? '' : ' without evidence');
    test('every combination has the first rule of the caller that fails: ' + id, () => {
      const found = [], counts = {};
      for (const input of combinationsOf(vector, run.record)) {
        const names = failing(rulesOf[caller](run, input, factsOf(input.revocations)(input.validationTime)));
        const result = resultOf(run, input);
        assert.equal(result, shown(names), `combination ${found.length} of ${id}, from 0`);
        for (const other of names.slice(1)) if (other !== names[0]) together.add(names[0] + ' ' + other);
        found.push(result);
        counts[result] = (counts[result] ?? 0) + 1;
      }
      assert.equal(found.length, count);
      assert.deepEqual(counts, results);
      assert.equal(digest(found.join('\n')), sha256);
    });
  }

  test('one case for each rule of each caller has the result that is written in it', async context => {
    const cases = vector.cases.filter(item => item.caller === caller);
    for (const {id, evidence, validationTime, revocations, expected, ...who} of cases)
      await context.test(id, () => assert.equal(resultOf(who, {validationTime, revocations: revocationInput(vector, revocations),
        evidence: evidence && evidenceOf(vector, evidence.record, evidence.chain, evidence)}), expected));
    assert.deepEqual([...new Set(cases.map(({expected}) => expected))].sort(),
      [...new Set(runs.flatMap(({results}) => Object.keys(results)))].sort());
  });

  if (caller === 'checkpointSignature') test('only the previous checkpoint has a result after the rule for the checkpoint in the record', () => {
    const {before} = own[caller], last = before.indexOf('checkpoint-not-covered');
    const reached = signature => runs.filter(run => run.signature === signature).flatMap(({results}) => Object.keys(results))
      .some(result => !before.slice(0, last + 1).includes(result));
    assert.deepEqual(['previous', 'current'].map(reached), [true, false]);
  });

  test('every two rules of a caller that can fail together do so in a combination', () => {
    const {before, after, never} = own[caller];
    const names = [...before, ...chain, ...after], impossible = never.map(pair => pair.join(' '));
    const every = names.flatMap((name, index) => names.slice(index + 1).map(later => [name, later]))
      .filter(pair => !pair.every(name => chain.includes(name))).map(pair => pair.join(' '));
    assert.deepEqual(impossible.filter(pair => !every.includes(pair)), [], 'each reason is about a pair');
    const seen = [...together].filter(pair => !pair.split(' ').every(name => chain.includes(name)));
    assert.deepEqual(seen.sort(), every.filter(pair => !impossible.includes(pair)).sort());
  });

  test('the parts of the vector are the tokens that it states', () => {
    assert.deepEqual([vector.issuedByTsa, vector.timesAreSynthetic], [false, true]);
    assert.deepEqual(Object.keys(vector.tokens), Object.keys(sources));
    for (const list of Object.values(vector.tokens)) for (const {tokenDerBase64, tokenDerSha256} of Object.values(list))
      assert.equal(digest(Buffer.from(tokenDerBase64, 'base64')), tokenDerSha256);
  });
}
