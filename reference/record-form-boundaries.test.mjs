import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {readCheckpointRecord, readLogTimeRecord, readOperationRecord, readRenewalRecord,
  readTokenRenewalRecord} from './covered-record.mjs';
import {restoreSyntheticLaterTimestampRecord} from './later-timestamp.mjs';
import {afterKeyEnd} from './log-key-end.mjs';
import {restoreSyntheticOuterEvidence} from './outer-evidence.mjs';
import {chainInput, tokenChain} from './token-chain.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const load = name => JSON.parse(read(name));
const base64 = value => Buffer.from(value, 'base64');
const vector = load('record-form-boundaries.json');
const readers = {operation: readOperationRecord, renewal: readRenewalRecord,
  checkpoint: readCheckpointRecord, logTime: readLogTimeRecord, tokenRenewal: readTokenRenewalRecord};
const documents = Object.fromEntries(Object.entries(vector.documents).map(([name, {vector: file, member}]) =>
  [name, member === undefined ? read(file) :
    base64(member.reduce((value, key) => value[key], load(file)))]));

// The JSON of the document without whitespace, with the value at its place and texts around it.
function changed({document, at, value, before = '', after = ''}) {
  const copy = JSON.parse(documents[document]);
  const holder = at.slice(0, -1).reduce((node, name) => node[name], copy);
  holder[at.at(-1)] = 'the place of the change';
  const parts = JSON.stringify(copy).split('"the place of the change"');
  assert.equal(parts.length, 2);
  return Buffer.from(before + parts.join(value) + after, 'utf8');
}

test('each changed record gives the recorded result', async context => {
  for (const item of vector.records)
    await context.test(item.id, () => {
      const reader = readers[item.document], usual = reader(documents[item.document]);
      const call = () => reader(changed(item));
      if (item.expected === 'read') assert.deepEqual(call(), usual);
      else if (item.expected === 'read-without-notes') {
        assert.notEqual(usual.notes.length, 0);
        assert.deepEqual(call(), {...usual, notes: []});
      } else assert.throws(call, {name: 'TypeError', message: item.expected});
    });
});

test('a log time record without notes does not cover the checkpoint', () => {
  const {noteBase64, publicKeyRawHex, time, trustedUntil, validationTime} = vector.decided;
  const decided = {note: base64(noteBase64), publicKeyRawHex, time: BigInt(Date.parse(time)) * 1000n};
  const items = vector.callers.filter(({caller}) => caller === 'logTime');
  assert.equal(items.length, 2);
  for (const {id, evidence, expected} of items) {
    const input = chainInput(vector, evidence, {});
    // The token over either record is valid, so only the record decides.
    assert.equal(tokenChain({...input, deadline: trustedUntil, validationTime}).result, 'counts', id);
    assert.deepEqual(afterKeyEnd(decided, trustedUntil, validationTime, input), [expected], id);
  }
});

const messages = {
  'outer-repeated-name': 'Duplicate outer record field',
  'outer-log-without-response': 'Log artifact requires retained timestamp response',
  'outer-bom': 'Outer record UTF-8 BOM is not accepted',
  'outer-base64': /^(?:timestamp request|timestamp response|log artifact) requires canonical base64 bytes$/,
  'later-format': 'Unexpected later outer record format',
  'later-trailing': 'Trailing later outer record bytes',
  'later-snapshot-fields': 'Freeze the first response and log bytes before the later target',
};
const refusal = rule => ({name: 'TypeError', message: messages[rule]});

test('each outer record gives the recorded result', async context => {
  for (const {id, text, expected} of vector.outer)
    await context.test(id, () => {
      const call = () => restoreSyntheticOuterEvidence(Buffer.from(text, 'utf8'));
      if (expected !== 'read') return assert.throws(call, refusal(expected));
      const record = call(), value = JSON.parse(text);
      const orNull = member => member === null ? null : base64(member);
      assert.deepEqual([record.compactJwsBytes(), record.timestampRequestDerBytes(),
        record.timestampResponseDerBytes(), record.unverifiedLogArtifactBytes()],
      [value.compactJwsBase64, value.timestampRequestDerBase64, value.timestampResponseDerBase64,
        value.unverifiedLogArtifactBase64].map(orNull));
    });
});

test('each later record gives the recorded result', async context => {
  for (const {id, base64: value, expected} of vector.later)
    await context.test(id, () => {
      const call = () => restoreSyntheticLaterTimestampRecord(base64(value));
      if (expected !== 'read') return assert.throws(call, refusal(expected));
      const record = call();
      assert.deepEqual(record.serializeBytes(), base64(value));
      assert.deepEqual([record.laterRequestDerBytes(), record.laterResponseDerBytes()], [null, null]);
    });
});
