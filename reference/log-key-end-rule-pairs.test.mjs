import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {readLogTimeRecord} from './covered-record.mjs';
import {keyEndCombinations, keyEndEvidence, keyEndResult, recordsOf} from './log-key-end-combinations.mjs';
import {configured, coveredBytes, holds, input, ruleOrder, signatures, vector as logTime, verifierOf} from './log-time.mjs';
import {attempt, chainRules, factsAt, failing, micros, readChain, statedResult} from './rules-alone.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/log-key-end-rule-pairs.json', import.meta.url), 'utf8'));
const digest = value => createHash('sha256').update(value).digest('hex');
const once = (read, name = key => key) => {
  const kept = new Map();
  return key => {
    if (!kept.has(name(key))) kept.set(name(key), read(key));
    return kept.get(name(key));
  };
};

// The conditions on the time of the checkpoint, each on its own, and the checkpoint that decides. A condition
// that needs what is not known is undefined. A checkpoint of the Ed25519 log has no time.
const conditionsOf = once(({proof: name, timeSource, validationTime, previousCheckpoint}) => {
  const source = configured(timeSource);
  const {covered, proof, policy} = input(name, validationTime, previousCheckpoint);
  const result = attempt(() => verifierOf(covered)(coveredBytes(covered), proof, policy));
  const inPrevious = result && result.index < result.previousSize;
  const stamp = inPrevious ? result.previousCheckpointTimestamp : result?.checkpointTimestamp;
  const time = stamp === undefined ? undefined : BigInt(stamp) * 1000000n, accuracy = source.accuracyMicros;
  return {end: source.trustedUntil, key: policy.publicKeyRawHex, time,
    note: result && (inPrevious ? policy.previousCheckpointNoteBytes : proof.checkpointNoteBytes), rules: [
      ['not-a-time-source', source.publicKeyRawHex === policy.publicKeyRawHex],
      ['operator-not-independent', source.operatorIndependent],
      ['not-ml-dsa-87', policy.signatureScheme === 'ml-dsa-87'],
      ['accuracy-not-configured', accuracy !== undefined],
      ['accuracy-below-one-second', accuracy === undefined ? undefined : accuracy >= 1000000],
      ['proof-refused', result !== undefined],
      ['content-not-covered', holds(covered, signatures[covered] ?? signatures.operation)],
      ['not-before-the-deadline', time === undefined || accuracy === undefined ? undefined :
        time + BigInt(accuracy) < micros(logTime.classicalDeadline)]]};
}, JSON.stringify);

// Every rule of the caller in the order of the draft. Without an end of trust, and until that end, there is no
// rule about the evidence or the facts.
const chainOf = once(readChain, ({chain}) => chain), heldOf = once(record => attempt(() => readLogTimeRecord(record)), digest);
const factsOf = once(revocations => once(validationTime => factsAt(validationTime, revocations)));
function rulesOf(log, {evidence, validationTime}) {
  const {end, key, time, note, rules} = conditionsOf({...vector.parts.logs[log], validationTime});
  if (end === undefined) return rules;
  if (validationTime === undefined) return [...rules, ['no-validation-time', false]];
  if (micros(validationTime) <= micros(end)) return rules;
  if (evidence === undefined) return [...rules, ['log-key-ended', false]];
  const held = heldOf(evidence.record), facts = factsOf(evidence.revocations)(validationTime), [first] = chainOf(evidence).tokens;
  return [...rules, ['time-record', held !== undefined], ['log-key-not-covered', held && held.publicKeyRawHex === key],
    ['checkpoint-not-covered', held && note && held.notes.some(one => one.equals(note))], ['revocation-form', facts !== undefined],
    ...chainRules(chainOf(evidence), evidence, validationTime, facts, micros(end)),
    ['checkpoint-after-the-token', first && time !== undefined ? time <= first.latest : undefined]];
}

const conditions = ['not-a-time-source', 'operator-not-independent', 'not-ml-dsa-87', 'accuracy-not-configured',
  'accuracy-below-one-second', 'proof-refused', 'content-not-covered', 'not-before-the-deadline'];
const chain = ['no-token', 'renewal-record', 'token-not-covered', 'root-not-trusted', 'token-not-verified', 'outside-its-certificates',
  'after-the-deadline', 'renewed-too-late', 'earlier-than-the-renewed-token', 'before-the-last-token', 'certificates-ended',
  'token-after-revocation', 'not-renewed-before-revocation'];
const LAST = 'checkpoint-after-the-token', evidenceRules = ['time-record', 'log-key-not-covered', 'checkpoint-not-covered', 'revocation-form'];
const names = [...conditions, 'no-validation-time', 'log-key-ended', ...evidenceRules, ...chain, LAST];
const shown = first => first === undefined ? 'counts' : first === 'revocation-form' || chain.includes(first) ? 'token-chain ' + first : first;

const together = new Set();
for (const {id, log, record, count, results, sha256} of vector.runs)
  test('every combination has the first rule that fails: ' + id, () => {
    const found = [], counts = {};
    for (const given of keyEndCombinations(vector, record)) {
      const fail = failing(rulesOf(log, given)), result = keyEndResult(vector, log, given);
      assert.equal(result, shown(fail[0]), `combination ${found.length} of ${id}, from 0`);
      for (const other of fail.slice(1)) if (other !== fail[0]) together.add(fail[0] + ' ' + other);
      found.push(result);
      counts[result] = (counts[result] ?? 0) + 1;
    }
    assert.equal(found.length, count);
    assert.deepEqual(counts, results);
    assert.equal(digest(found.join('\n')), sha256);
  });

test('each case has the result that is written in it, and every result has a case', async context => {
  for (const item of vector.cases) {
    const {id, log, evidence, validationTime, revocations} = item;
    await context.test(id, () => assert.equal(keyEndResult(vector, log, {validationTime,
      evidence: evidence && keyEndEvidence(vector, evidence, revocations)}), statedResult(item)));
  }
  assert.deepEqual([...new Set(vector.cases.map(statedResult))].sort(),
    [...new Set(vector.runs.flatMap(({results}) => Object.keys(results)))].sort());
});

test('a case that does not state its result in the form of the vector is refused', () => {
  assert.deepEqual([{expected: 'counts'}, {expected: 'token-chain', chainRule: 'no-token'}].map(statedResult),
    ['counts', 'token-chain no-token']);
  for (const item of [{}, {chainRule: 'no-token'}, {expected: null}, {expected: ['counts']},
    {expected: 'token-chain no-token'}, {expected: 'token-chain no-token', chainRule: ''},
    {expected: 'log-key-ended', chainRule: ''}, {expected: 'token-chain', chainRule: null},
    {expected: 'token-chain', chainRule: undefined}, {expected: 'token-chain', chainRule: ['no-token']},
    {expected: ''}, {expected: 'token-chain'}, {expected: 'counts', chainRule: 'no-token'},
    {expected: 'token-chain', chainRule: 'no token'}])
    assert.throws(() => statedResult(item), /No result in the form of the vector/, JSON.stringify(item));
});

test('a validation time of null stands for none, whatever call comes first', () => {
  for (const log of ['ordinary', 'noEnd', 'refusedProof'])
    for (const times of [[null, undefined], [undefined, null]])
      assert.deepEqual(times.map(validationTime => keyEndResult(vector, log, {validationTime})),
        Array(2).fill({ordinary: 'no-validation-time', noEnd: 'counts', refusedProof: 'proof-refused'}[log]), log);
});

test('until the end of trust, and without one, the caller reads neither the evidence nor the facts', () => {
  const names = [];
  const evidence = new Proxy({}, {get: (_, name) => { names.push(name); }, ownKeys: () => { names.push('all'); return []; }});
  const at = (log, validationTime) => keyEndResult(vector, log, {evidence, validationTime});
  const {trustedUntil} = vector.parts.logs.ordinary.timeSource;
  assert.deepEqual([at('ordinary', trustedUntil), at('noEnd', '2039-01-01T00:00:00Z'), at('noEnd', undefined)], ['counts', 'counts', 'counts']);
  assert.deepEqual(names, []);
  assert.equal(at('ordinary', new Date(Date.parse(trustedUntil) + 1000).toISOString().replace('.000', '')), 'time-record');
  assert.deepEqual(names, ['record']);
});

// Each pair of two conditions on the time, with the vector and the case that has it. The JWS in the
// Ed25519 log holds no public key, so its content never fits.
const conditionPairs = [
  ['not-a-time-source operator-not-independent', 'caller-rule-order', 'another-source-and-operator'],
  ['not-a-time-source not-ml-dsa-87', 'caller-rule-order', 'another-source-and-ed25519'],
  ['not-a-time-source accuracy-not-configured', 'caller-rule-order', 'another-source-and-no-accuracy'],
  ['not-a-time-source accuracy-below-one-second', 'caller-rule-order', 'another-source-and-low-accuracy'],
  ['not-a-time-source proof-refused', 'caller-rule-order', 'another-source-and-proof'],
  ['not-a-time-source content-not-covered', 'caller-rule-order', 'another-source-and-content'],
  ['not-a-time-source not-before-the-deadline', 'caller-rule-order', 'another-source-and-deadline'],
  ['operator-not-independent not-ml-dsa-87', 'caller-rule-order', 'operator-and-ed25519'],
  ['operator-not-independent accuracy-not-configured', 'caller-rule-order', 'operator-and-no-accuracy'],
  ['operator-not-independent accuracy-below-one-second', 'caller-rule-order', 'operator-and-low-accuracy'],
  ['operator-not-independent proof-refused', 'caller-rule-order', 'operator-and-proof'],
  ['operator-not-independent content-not-covered', 'caller-rule-order', 'operator-and-content'],
  ['operator-not-independent not-before-the-deadline', 'caller-rule-order', 'operator-and-deadline'],
  ['not-ml-dsa-87 accuracy-not-configured', 'caller-rule-order', 'ed25519-and-no-accuracy'],
  ['not-ml-dsa-87 accuracy-below-one-second', 'caller-rule-order', 'ed25519-and-low-accuracy'],
  ['not-ml-dsa-87 proof-refused', 'caller-rule-order', 'ed25519-and-proof'],
  ['not-ml-dsa-87 content-not-covered', 'log-time-coverage', 'ed25519-log'],
  ['accuracy-not-configured proof-refused', 'caller-rule-order', 'no-accuracy-and-proof'],
  ['accuracy-not-configured content-not-covered', 'caller-rule-order', 'no-accuracy-and-content'],
  ['accuracy-below-one-second proof-refused', 'caller-rule-order', 'low-accuracy-and-proof'],
  ['accuracy-below-one-second content-not-covered', 'caller-rule-order', 'low-accuracy-and-content'],
  ['accuracy-below-one-second not-before-the-deadline', 'caller-rule-order', 'low-accuracy-and-deadline'],
  ['proof-refused content-not-covered', 'caller-rule-order', 'proof-and-content'],
  ['content-not-covered not-before-the-deadline', 'caller-rule-order', 'content-and-deadline'],
];
const neverConditions = [
  // A checkpoint of the Ed25519 log and a refused proof have no time.
  'not-ml-dsa-87 not-before-the-deadline', 'proof-refused not-before-the-deadline',
  // An accuracy that is not configured has no value and gives no latest time.
  'accuracy-not-configured accuracy-below-one-second', 'accuracy-not-configured not-before-the-deadline',
];

test('each pair of two conditions on the time has the case that is named for it, or cannot fail', async context => {
  const every = conditions.flatMap((name, index) => conditions.slice(index + 1).map(later => `${name} ${later}`));
  assert.deepEqual([...conditionPairs.map(([pair]) => pair), ...neverConditions].sort(), every.sort());
  const files = {'caller-rule-order': ruleOrder.logTime, 'log-time-coverage': logTime.cases};
  for (const [pair, file, id] of conditionPairs)
    await context.test(`${pair}: ${file} ${id}`, () => {
      const [item, ...others] = files[file].filter(one => one.id === id);
      assert(item && others.length === 0);
      const {proof, timeSource, verificationTime: validationTime, previousCheckpoint, expected} = item;
      const fail = failing(conditionsOf({proof, timeSource, validationTime, previousCheckpoint}).rules);
      assert.deepEqual([fail.slice(0, 2).join(' '), fail[0]], [pair, expected]);
    });
  // Neither a case nor a log of the runs shows a pair that is said to be impossible.
  const inputs = [...Object.values(files).flat().filter(({timeSource}) => timeSource !== null).map(({verificationTime: validationTime, proof, timeSource, previousCheckpoint}) =>
    ({proof, timeSource, validationTime, previousCheckpoint})), ...Object.values(vector.parts.logs)];
  for (const input of inputs) {
    const fail = failing(conditionsOf(input).rules);
    for (const pair of neverConditions) assert(!pair.split(' ').every(name => fail.includes(name)), pair);
  }
});

// The pairs that cannot fail together. Pairs of two conditions on the time have the test above, and pairs of
// two rules of the chain that of the JWS combinations.
const never = [
  // Without a validation time no later rule applies.
  ...['log-key-ended', ...evidenceRules, ...chain, LAST].map(later => ['no-validation-time', later]),
  // Every later rule needs evidence, also the one about the facts, which are beside the chain here.
  ...[...evidenceRules, ...chain, LAST].map(later => ['log-key-ended', later]),
  // A record that cannot be read has no key and no checkpoint.
  ...['log-key-not-covered', 'checkpoint-not-covered'].map(later => ['time-record', later]),
  // A refused proof gives no checkpoint, and a checkpoint of the Ed25519 log has no time.
  ['proof-refused', 'checkpoint-not-covered'], ['proof-refused', LAST], ['not-ml-dsa-87', LAST],
  // A list of a wrong form states no revocation.
  ['revocation-form', 'token-after-revocation'], ['revocation-form', 'not-renewed-before-revocation'],
  // A chain without a token has no time.
  ['no-token', LAST],
].map(pair => pair.join(' '));

test('every two rules that can fail together do so in a combination', () => {
  const inOneGroup = pair => [conditions, chain].some(group => pair.every(name => group.includes(name)));
  const every = names.flatMap((name, index) => names.slice(index + 1).map(later => [name, later]))
    .filter(pair => !inOneGroup(pair)).map(pair => pair.join(' '));
  assert.deepEqual(never.filter(pair => !every.includes(pair)), [], 'each reason is about a pair');
  assert.deepEqual([...together].filter(pair => !inOneGroup(pair.split(' '))).sort(), every.filter(pair => !never.includes(pair)).sort());
});

test('the parts of the vector are the records and tokens that it states', () => {
  assert.deepEqual([vector.issuedByTsa, vector.timesAreSynthetic], [false, true]);
  assert.deepEqual(Object.keys(vector.tokens), Object.keys(recordsOf(vector)));
  for (const list of Object.values(vector.tokens)) for (const {tokenDerBase64, tokenDerSha256} of Object.values(list))
    assert.equal(digest(Buffer.from(tokenDerBase64, 'base64')), tokenDerSha256);
});
