import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {combinationsOf, holder, recordsOf} from './evidence-combinations.mjs';
import {jwsSignatureAt, renewalContents} from './jws-signature.mjs';
import {chainRules, factsAt, failing, micros, readChain} from './rules-alone.mjs';

const vector = JSON.parse(readFileSync(
  new URL('../vectors/jws-signature-beside-the-rsa-token.json', import.meta.url), 'utf8'));
const read = evidence => ({held: renewalContents(evidence.record, holder.snapshot), ...readChain(evidence)});

// Every rule of the caller after the verification of the JWS, in the order of the draft, each
// evaluated on its own. Returns the names of those that fail; the first is the result. A rule that
// needs what is not known is undefined and not among them.
function rulesThatFail({held, ...chain}, {evidence, validationTime, revocations, deadline}) {
  const facts = factsAt(validationTime, revocations);
  return failing([
    ['snapshot-not-covered', held.snapshot?.equals(holder.snapshot) === true],
    ['jws-key-not-covered', held.jwsKey?.equals(holder.jwsKey) === true],
    ['revocation-form', facts !== undefined],
    ...chainRules(chain, evidence, validationTime, facts, micros(deadline)),
  ]);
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
