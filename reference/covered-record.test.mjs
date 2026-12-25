import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {readCheckpointRecord, readCoveredRecord, readOperationRecord, readRenewalRecord}
  from './covered-record.mjs';
import {checkFixedToken, isBefore, latestTime, withinValidity} from './fixed-timestamp-token.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const load = name => JSON.parse(read(name));
const vector = load('covered-record-form.json');
const base64 = value => Buffer.from(value, 'base64');
const covered = (file, name) => base64(load(file).covered[name].bytesBase64);
// The reader of each kind and a merged record with the same content in its usual form.
const kinds = {
  operation: [readOperationRecord, read('operation-evidence.json')],
  renewal: [readRenewalRecord, covered('first-token-renewal.json', 'snapshotRootAndJwsKey')],
  checkpoints: [readCheckpointRecord, covered('log-checkpoint-coverage.json', 'bothCheckpoints')],
};

for (const [kind, [reader, usual]] of Object.entries(kinds))
  test(`the form of each ${kind} record gives the recorded result`, async context => {
    for (const {id, expected, rule, recordBase64} of vector[kind])
      await context.test(id, () => {
        assert.notDeepEqual(base64(recordBase64), usual);
        if (expected === 'covers') assert.deepEqual(reader(base64(recordBase64)), reader(usual));
        else assert.throws(() => reader(base64(recordBase64)), {message: rule});
      });
  });

test('every token is valid, so only the record decides', () => {
  for (const {id, recordBase64, token} of Object.keys(kinds).flatMap(kind => vector[kind])) {
    const bytes = base64(token.tokenDerBase64);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), token.tokenDerSha256, id);
    const time = checkFixedToken(bytes, base64(recordBase64), base64(vector.trustAnchorDerBase64));
    assert(withinValidity(time) && isBefore(latestTime(time), '2026-12-02T00:00:00Z'), id);
  }
});

test('the whitespace before a colon does not hide a repeated name', () => {
  for (const space of ['', ' ', '\t\r\n', ' '.repeat(1000)]) {
    assert.deepEqual(readCoveredRecord(Buffer.from(`{"a"${space}:1,"b"${space}:[":"]}`)), {a: 1, b: [':']});
    assert.throws(() => readCoveredRecord(Buffer.from(`{"a"${space}:1,"\\u0061"${space}:1}`)),
      {message: 'record-repeated-name'});
  }
});
