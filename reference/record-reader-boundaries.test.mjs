import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {readCheckpointRecord, readLogTimeRecord, readOperationRecord, readRenewalRecord,
  readTokenRenewalRecord} from './covered-record.mjs';
import {restoreSyntheticLaterTimestampRecord} from './later-timestamp.mjs';
import {restoreSyntheticLogProofArtifact, verifySyntheticOlderLogProof,
  verifySyntheticTiledLogProof} from './log-proof.mjs';
import {restoreSyntheticOuterEvidence} from './outer-evidence.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const load = name => JSON.parse(read(name));
const base64 = value => Buffer.from(value, 'base64');
const vector = load('record-reader-boundaries.json');
const stored = ({vector: file, member}) => member === undefined ? read(file) :
  base64(member.reduce((value, name) => value[name], load(file)));
const usual = Object.fromEntries(Object.entries(vector.documents).map(([name, place]) => [name, stored(place)]));

// The JSON of the document without whitespace, with the joined parts at the place of the case.
function changed({document, at, value}) {
  const text = value.map(part => typeof part === 'string' ? part : part[0].repeat(part[1])).join('');
  if (at.length === 0) return Buffer.from(text);
  const copy = JSON.parse(usual[document]);
  const holder = at.slice(0, -1).reduce((node, name) => node[name], copy);
  holder[at.at(-1)] = 'the place of the change';
  const parts = JSON.stringify(copy).split('"the place of the change"');
  assert.equal(parts.length, 2);
  return Buffer.from(parts.join(text));
}
function later(snapshot) {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(snapshot.length);
  return Buffer.concat([Buffer.from('CCS2'), length, snapshot, Buffer.alloc(8)]);
}
const readers = {
  operation: readOperationRecord, renewal: readRenewalRecord, checkpoint: readCheckpointRecord,
  logTime: readLogTimeRecord, tokenRenewal: readTokenRenewalRecord,
  outer: bytes => restoreSyntheticOuterEvidence(bytes).compactJwsBytes(),
  later: bytes => restoreSyntheticOuterEvidence(restoreSyntheticLaterTimestampRecord(later(bytes))
    .targetSnapshotBytes()).compactJwsBytes(),
  artifact: restoreSyntheticLogProofArtifact,
};
const messages = {
  'outer-value': 'Unexpected outer record value',
  'outer-names': 'Unexpected synthetic outer record shape',
  'outer-base64': 'log artifact requires canonical base64 bytes',
  'artifact-depth': 'Log proof artifact is nested too deeply',
  'artifact-index': 'Noncanonical synthetic log proof artifact',
  'artifact-format': 'Noncanonical synthetic log proof artifact',
  'artifact-base64': /^(?:checkpoint|entry bundle|level-zero tile) must be canonical base64$/,
  'artifact-path': /^(?:inclusion|consistency) node 0 must be a 32-byte lowercase hex hash$/,
  'checkpoint-size': 'Checkpoint is empty or outside the synthetic size bound',
  'entry-count': 'Entry count differs from checkpoint',
  'tile-width': 'Level-zero partial tile has wrong width',
  'log-scheme': 'Unsupported log signature scheme',
  'log-key-id': 'Trusted log key ID must be four lowercase hex bytes',
  'log-key': /^(?:trusted log public key must be a 32-byte lowercase hex hash|Trusted ML-DSA-87 log key must be 2592 raw bytes in lowercase hex)$/,
};
const refusal = rule => ({name: 'TypeError', message: messages[rule] ?? rule});

for (const group of ['records', 'outer', 'artifacts'])
  test(`each changed document of ${group} gives the recorded result`, async context => {
    for (const item of vector[group])
      await context.test(item.id, () => {
        const reader = readers[item.document], call = () => reader(changed(item));
        if (item.expected === 'read') assert.deepEqual(call(), reader(usual[item.document]));
        else assert.throws(call, refusal(item.expected));
      });
  });

const jws = Buffer.from(load('optional-jws.json').compactAscii, 'ascii');
const testPolicy = load('log-test-policy.json'), transition = load('log-signature-transition.json');
const five = restoreSyntheticLogProofArtifact(usual.artifact);
const seven = restoreSyntheticLogProofArtifact(
  base64(load('same-log-append-renewal.json').appendedProofArtifactBase64));
const {origin, keyName, keyIdHex, publicKeyRawHex, previousCheckpointBase64} = testPolicy;
const ed25519 = {origin, keyName, keyIdHex, publicKeyRawHex};

test('an artifact with an empty member is restored, and its verification fails', async context => {
  const policy = {...ed25519, previousCheckpointNoteBytes: base64(previousCheckpointBase64)};
  verifySyntheticTiledLogProof(jws, five, policy);
  for (const item of vector.empty)
    await context.test(item.id, () => {
      assert.equal(item.restored, true);
      const proof = restoreSyntheticLogProofArtifact(changed(item));
      assert.equal(proof[item.at[0].slice(0, -'Base64'.length) + 'Bytes'].length, 0);
      assert.throws(() => verifySyntheticTiledLogProof(jws, proof, policy), refusal(item.expected));
    });
});

// The steps from size 5 to size 7, which each log has signed.
const steps = {
  'ed25519-external': {policy: ed25519, from: five.checkpointNoteBytes, to: seven.checkpointNoteBytes},
  'ml-dsa-87': {policy: {...transition.mlDsa87Policy, at: Number(transition.nextTimestamp)},
    from: base64(transition.notes.fiveBoth), to: base64(transition.notes.sevenMlDsa87)},
};
test('each changed log policy gives the recorded result', async context => {
  for (const item of vector.policies)
    await context.test(item.id, () => {
      const {policy, from, to} = steps[item.log], own = {...policy};
      delete own[item.member];
      if (Object.hasOwn(item, 'value')) own[item.member] = item.value;
      const call = changedPolicy => item.call === 'tiled' ?
        verifySyntheticTiledLogProof(jws, {...seven, checkpointNoteBytes: to},
          {...changedPolicy, previousCheckpointNoteBytes: from}) :
        verifySyntheticOlderLogProof(jws, {...five, checkpointNoteBytes: from}, seven.consistencyPathHex,
          {...changedPolicy, acceptedCheckpointNoteBytes: to});
      if (item.expected === 'read') assert.deepEqual(call(own), call(policy));
      else {
        call(policy);
        assert.throws(() => call(own), refusal(item.expected));
      }
    });
});
