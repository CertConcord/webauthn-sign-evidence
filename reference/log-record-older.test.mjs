import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {inspectSyntheticOperation} from './evidence.mjs';
import {isBefore} from './fixed-timestamp-token.mjs';
import {afterKeyEnd, evidenceBytes, keyEnd} from './log-key-end.mjs';
import {chainInput, isValidationTime, revocationInput} from './token-chain.mjs';
import {verifySyntheticLogKeyChange, verifySyntheticOlderLogProof,
  verifySyntheticOlderRecordLogProof, verifySyntheticRecordLogKeyChange} from './log-proof.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const vector = JSON.parse(read('log-record-older.json'));
const ruleOrder = JSON.parse(read('caller-rule-order.json'));
const storedRevocations = JSON.parse(read('stored-proof-revocations.json'));
const operation = read('operation-evidence.json');
const covered = {operation,
  jws: Buffer.from(JSON.parse(read('optional-jws.json')).compactAscii, 'ascii')};
const functions = {
  record: {older: verifySyntheticOlderRecordLogProof, change: verifySyntheticRecordLogKeyChange},
  jws: {older: verifySyntheticOlderLogProof, change: verifySyntheticLogKeyChange},
};
const base64 = value => Buffer.from(value, 'base64');
const messages = {
  'accepted-not-larger': 'Accepted checkpoint is not larger than the checkpoint of the proof',
  'another-entry': 'Logged entry differs from the complete JWS digest entry',
  'checkpoint-order': 'ML-DSA-87 checkpoint of the proof is later than the accepted checkpoint',
  'common-checkpoint': 'The two steps of a log key change do not share one checkpoint',
  consistency: 'Checkpoint consistency proof failed',
  'entry-index': 'Log entry index is outside the signed tree',
  'order-across-keys':
    'Old log key signed a smaller tree later than the new log key signed a larger tree',
};

// The inputs of one step of one key.
function step(key, {call, proof, from, to}, entryIndex, at = vector.verificationTime) {
  const [first, last] = [from, to].map(name => base64(vector.notes[name]));
  const path = vector.consistencyPathsHex[`${from[0]}-${to[0]}`];
  const stored = vector.proofs[proof];
  const policy = {signatureScheme: 'ml-dsa-87', origin: vector.origin, keyName: vector.origin,
    ...vector.keys[key], at: Date.parse(at) / 1000};
  const result = {proof: {entryIndex: entryIndex ?? stored.entryIndex,
    checkpointNoteBytes: call === 'older' ? first : last,
    entryBundleBytes: base64(stored.entryBundleBase64),
    levelZeroTileBytes: base64(stored.levelZeroTileBase64),
    inclusionPathHex: stored.inclusionPathHex, consistencyPathHex: call === 'older' ? [] : path}};
  return call === 'older' ? {...result, laterConsistencyPathHex: path,
    policy: {...policy, acceptedCheckpointNoteBytes: last}} :
    {...result, policy: {...policy, previousCheckpointNoteBytes: first}};
}

function verifyCase(item, at) {
  const {older, change} = functions[item.function];
  const bytes = covered[item.covered];
  const first = step('old', item.oldKey, item.entryIndex, at);
  if (item.newKey) return change(bytes, first, step('new', item.newKey, undefined, at));
  return {oldKey: older(bytes, first.proof, first.laterConsistencyPathHex, first.policy)};
}

// The time of the first checkpoint of the step whose tree holds the entry. A stored proof
// always has the entry in its own checkpoint; the accepted checkpoint is later.
function timeOf(result) {
  if (result.acceptedSize !== undefined) return result.checkpointTimestamp;
  return result.index < result.previousSize ?
    result.previousCheckpointTimestamp : result.checkpointTimestamp;
}

// Example caller for one key. The record is the exact operation record, so its content is
// that of the covered signature. source is the own configuration of the caller for this key.
function coverage(result, source) {
  if (source === null) return 'not-a-time-source';
  if (source.operatorIndependent !== true) return 'operator-not-independent';
  if (source.accuracyMicros === undefined) return 'accuracy-not-configured';
  if (source.accuracyMicros < 1000000) return 'accuracy-below-one-second';
  const latest = BigInt(timeOf(result)) * 1000000n + BigInt(source.accuracyMicros);
  return isBefore(latest, vector.classicalDeadline) ?
    'counts' : 'not-before-the-deadline';
}

for (const group of ['older', 'changes'])
  test(`record proofs: ${group}`, async context => {
    for (const item of vector[group])
      await context.test(item.id, () => {
        if (item.expected === 'proof-refused') {
          assert.throws(() => verifyCase(item), {message: messages[item.rule]});
          return;
        }
        const result = verifyCase(item);
        const decision = {oldKey: coverage(result.oldKey, item.sources.old)};
        if (result.newKey) decision.newKey = coverage(result.newKey, item.sources.new);
        assert.deepEqual(group === 'older' ? decision.oldKey : decision, item.expected);
      });
  });

// The same caller with a validation time. The end of trust is that of the key which signed
// the time, and the checkpoint to be covered is the one that states it. A rule of the chain
// follows the name token-chain.
function coverageAt(item, name, result, sources, validationTime, bytes) {
  const key = {oldKey: 'old', newKey: 'new'}[name];
  const covers = coverage(result, sources[key]);
  if (covers !== 'counts') return covers;
  const {from, to} = item[name];
  const inFirst = result.acceptedSize !== undefined || result.index < result.previousSize;
  return afterKeyEnd({publicKeyRawHex: vector.keys[key].publicKeyRawHex,
    time: BigInt(timeOf(result)) * 1000000n, note: base64(vector.notes[inFirst ? from : to])},
  sources[key].trustedUntil, validationTime, bytes).join(' ');
}

// The result for each key of a stored proof or a change of the log key. The proof is verified at the validation
// time too, so the form of that time comes first.
function decisions(item, sources, validationTime, evidence) {
  const names = item.newKey ? ['oldKey', 'newKey'] : ['oldKey'];
  const wrong = validationTime !== undefined && !isValidationTime(validationTime);
  const result = wrong ? undefined : verifyCase(item, validationTime);
  if (result) assert.deepEqual(Object.keys(result).filter(name => result[name] !== undefined), names);
  return Object.fromEntries(names.map(name => [name, wrong ? 'validation-time-form' :
    coverageAt(item, name, result[name], sources, validationTime, evidence)]));
}

test('a validation time of another form comes before the proof and the rules of each key', () => {
  const refused = vector.older.find(({expected}) => expected === 'proof-refused');
  assert.throws(() => decisions(refused, {old: null}, '2027-09-01T00:00:00Z'), {message: messages[refused.rule]});
  for (const value of ['2027-09-01T00:00:00', null, '', []]) {
    for (const item of [refused, vector.older[0]])
      assert.deepEqual(decisions(item, {old: null}, value), {oldKey: 'validation-time-form'});
    assert.deepEqual(decisions(vector.changes[0], {old: null, new: null}, value),
      {oldKey: 'validation-time-form', newKey: 'validation-time-form'});
  }
});

test('the end of trust is that of the key which signed the time', async context => {
  const items = new Map([...vector.older, ...vector.changes].map(item => [item.id, item]));
  for (const {id, use, sources, validationTime, evidence, expected} of keyEnd.stored)
    await context.test(id, () => {
      assert.deepEqual(decisions(items.get(use), sources, validationTime, evidenceBytes(evidence)), expected);
    });
});

test('facts about certificates count only for a key whose trust has ended', async context => {
  const withRecord = {...keyEnd, recordsBase64: {...keyEnd.recordsBase64, ...storedRevocations.recordsBase64}};
  for (const {id, use, sources, validationTime, evidence, revocations, expected} of storedRevocations.stored)
    await context.test(id, () => {
      const given = {...chainInput(withRecord, evidence, {operation}), revocations: revocationInput(storedRevocations, revocations)};
      assert.deepEqual(decisions(caseOf(use), sources, validationTime, given), expected);
    });
  for (const {id, use, proof, sources, validationTime, evidence, revocations, expected} of storedRevocations.storedEnd)
    await context.test(id, () => {
      const {oldKey, newKey, ...rest} = caseOf(use);
      const item = {...rest, oldKey: {...oldKey, proof}, newKey: {...newKey, proof}};
      const given = {...chainInput(ruleOrder, evidence, {}), revocations: revocationInput(storedRevocations, revocations)};
      assert.deepEqual(decisions(item, sources, validationTime, given), expected);
    });
});

test('until the end of trust in a key, and without one, neither the evidence nor the facts are read', () => {
  const names = [], evidence = new Proxy({}, {get: (_, name) => { names.push(name); },
    ownKeys: () => { names.push('all'); return []; }});
  const [end, at] = ['2027-06-01T00:00:00Z', '2027-09-01T00:00:00Z'];
  const source = trustedUntil => ({accuracyMicros: 1000000, operatorIndependent: true, trustedUntil});
  const decide = (use, name, trustedUntil, validationTime) => {
    const item = caseOf(use), key = {oldKey: 'old', newKey: 'new'}[name];
    return coverageAt(item, name, verifyCase(item, validationTime)[name], {[key]: source(trustedUntil)}, validationTime, evidence);
  };
  for (const [use, name] of [['older-before', 'oldKey'], ['old-key-covers', 'oldKey'], ['new-key-covers', 'newKey']]) {
    assert.deepEqual([decide(use, name, end, end), decide(use, name, undefined, at)], ['counts', 'counts'], use);
    assert.deepEqual(names, []);
    assert.equal(decide(use, name, end, at), 'time-record');
    assert.deepEqual(names.splice(0), ['record']);
  }
});

const caseOf = use => [...vector.older, ...vector.changes].find(({id}) => id === use);

test('the first rule that fails gives the result of a stored proof', async context => {
  for (const {id, use, sources, expected} of ruleOrder.storedProofs)
    await context.test(id, () => {
      let result;
      try {
        result = verifyCase(caseOf(use));
      } catch ({message}) {
        assert.equal(message, messages[caseOf(use).rule]);
        assert.equal(expected, 'proof-refused');
        return;
      }
      assert.equal(coverage(result.oldKey, sources.old), expected);
    });
});

test('the token covers the first checkpoint only if the tree of that checkpoint has the entry', async context => {
  for (const {id, use, proof, sources, validationTime, evidence, expected} of ruleOrder.storedEnd)
    await context.test(id, () => {
      const {oldKey, newKey, ...item} = caseOf(use);
      Object.assign(item, {oldKey: {...oldKey, proof}, newKey: {...newKey, proof}});
      assert.deepEqual(decisions(item, sources, validationTime, chainInput(ruleOrder, evidence, {})), expected);
    });
});

test('the covered signature is the listed one, and the times are synthetic', () => {
  const [listed] = inspectSyntheticOperation(JSON.parse(operation), {requireAttestation: false,
    requireUserPresence: false, requireUserVerification: false,
    requireAssociatedWebAuthnResult: false}).classicalSignatures;
  const signature = Buffer.from(JSON.parse(operation).signingOperation.signatureHex, 'hex');
  assert.equal(createHash('sha256').update(signature).digest('hex'), listed.signatureHash);
  assert.equal(vector.timesAreSynthetic, true);
  assert(vector.checkpointsGeneratedOn > vector.classicalDeadline.slice(0, 10));
});

test('a proof handed to the function of the other entry is valid in its own function', () => {
  const swapped = [...vector.older, ...vector.changes].filter(({rule}) => rule === 'another-entry');
  assert.equal(swapped.length, 4);
  for (const item of swapped)
    assert(verifyCase({...item, function: item.function === 'jws' ? 'record' : 'jws'}), item.id);
});
