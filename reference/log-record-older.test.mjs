import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {inspectSyntheticOperation} from './evidence.mjs';
import {afterKeyEnd, evidenceBytes, keyEnd} from './log-key-end.mjs';
import {chainInput} from './token-chain.mjs';
import {verifySyntheticLogKeyChange, verifySyntheticOlderLogProof,
  verifySyntheticOlderRecordLogProof, verifySyntheticRecordLogKeyChange} from './log-proof.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const vector = JSON.parse(read('log-record-older.json'));
const ruleOrder = JSON.parse(read('caller-rule-order.json'));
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
  return latest < BigInt(Date.parse(vector.classicalDeadline)) * 1000n ?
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
// the time, and the checkpoint to be covered is the one that states it.
function coverageAt(item, name, result, sources, validationTime, bytes) {
  const key = {oldKey: 'old', newKey: 'new'}[name];
  const covers = coverage(result, sources[key]);
  if (covers !== 'counts') return covers;
  const {from, to} = item[name];
  const inFirst = result.acceptedSize !== undefined || result.index < result.previousSize;
  const [rule] = afterKeyEnd({publicKeyRawHex: vector.keys[key].publicKeyRawHex,
    time: BigInt(timeOf(result)) * 1000000n, note: base64(vector.notes[inFirst ? from : to])},
  sources[key].trustedUntil, validationTime, bytes);
  return rule;
}

test('the end of trust is that of the key which signed the time', async context => {
  const items = new Map([...vector.older, ...vector.changes].map(item => [item.id, item]));
  for (const {id, use, sources, validationTime, evidence, expected} of keyEnd.stored)
    await context.test(id, () => {
      const item = items.get(use);
      const result = verifyCase(item, validationTime);
      assert.deepEqual(Object.fromEntries(Object.keys(expected).map(name => [name,
        coverageAt(item, name, result[name], sources, validationTime, evidenceBytes(evidence))])), expected);
      assert.equal(result.newKey === undefined, expected.newKey === undefined);
    });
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
      const result = verifyCase(item, validationTime);
      assert.deepEqual(Object.fromEntries(Object.keys(expected).map(name => [name, coverageAt(item, name,
        result[name], sources, validationTime, chainInput(ruleOrder, evidence, {}))])), expected);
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
