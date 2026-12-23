import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {verifySyntheticTiledLogProof} from './log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('log-ml-dsa-87-checkpoint-rejections.json');
const merged = load(vector.mergedVector);
const base = load('log-proof.json').proof;
const jws = Buffer.from(load('optional-jws.json').compactAscii, 'ascii');
const decode = value => Buffer.from(value, 'base64');
const cases = new Map(vector.cases.map(item => [item.id, item]));
const reasons = {
  'no-trusted-signature': 'No trusted checkpoint signature',
  'invalid-signature': 'Invalid trusted checkpoint signature',
  'key-size': 'Trusted ML-DSA-87 log key must be 2592 raw bytes in lowercase hex',
  'timestamp-zero': 'ML-DSA-87 checkpoint timestamp is zero',
  'timestamp-future': 'ML-DSA-87 checkpoint timestamp is in the future',
  'duplicate-identity': 'Duplicate checkpoint signature identity',
  'checkpoint-order': 'Previous ML-DSA-87 checkpoint is later than the current checkpoint',
};

const noteBytes = name => decode(name.startsWith('merged:') ?
  merged[name.slice('merged:'.length)] : vector.notes[name].noteBase64);

function run({previous, current, policy = {}}, overrides = {}) {
  return verifySyntheticTiledLogProof(jws, {
    entryIndex: base.entryIndex,
    checkpointNoteBytes: noteBytes(current),
    entryBundleBytes: decode(base.entryBundleBase64),
    levelZeroTileBytes: decode(base.levelZeroTileBase64),
    inclusionPathHex: base.inclusionPathHex,
    consistencyPathHex: base.consistencyPathHex,
  }, {
    signatureScheme: 'ml-dsa-87', origin: merged.origin, keyName: merged.keyName,
    keyIdHex: policy.keyIdHex ? vector.keyIdsHex[policy.keyIdHex] : merged.keyIdHex,
    publicKeyRawHex: policy.publicKeyRawHex ? vector[policy.publicKeyRawHex] : merged.publicKeyRawHex,
    at: merged.at, previousCheckpointNoteBytes: noteBytes(previous), ...overrides,
  });
}

const spki = (algorithm, hex) => createPublicKey({key: Buffer.concat([Buffer.from(algorithm === 'ml-dsa-87' ?
  '30820a32300b060960864801650304031303820a2100' :
  '30820532300b06096086480165030403110382052100', 'hex'), Buffer.from(hex, 'hex')]),
format: 'der', type: 'spki'});
const keys = {log: spki('ml-dsa-87', merged.publicKeyRawHex),
  otherMlDsa87: spki('ml-dsa-87', vector.otherMlDsa87PublicKeyRawHex),
  mlDsa44: spki('ml-dsa-44', vector.mlDsa44PublicKeyRawHex)};

function u64(value) {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes;
}
const opaque = value => Buffer.concat([Buffer.from([Buffer.byteLength(value)]), Buffer.from(value)]);

function parse(noteBase64) {
  const text = decode(noteBase64).toString('utf8');
  const split = text.lastIndexOf('\n\n');
  return {body: text.slice(0, split + 1), lines: text.slice(split + 2, -1).split('\n').map(line => {
    const [, name, value] = /^\u2014 (\S+) (\S+)$/.exec(line);
    return {name, value: decode(value)};
  })};
}

test('each checkpoint case gives its recorded result and reason', async context => {
  for (const item of vector.cases)
    await context.test(item.id, () => {
      if (item.expected.result === 'accept') {
        assert.equal(run(item).currentSize, 5);
        return;
      }
      assert(Object.hasOwn(reasons, item.expected.reason));
      assert.throws(() => run(item),
        {name: 'TypeError', message: reasons[item.expected.reason]});
    });
});

test('each rejected case names an accepted case that differs in one input', () => {
  for (const item of vector.cases.filter(entry => entry.expected.result === 'reject')) {
    const pair = cases.get(item.pairedWith);
    assert.equal(pair.expected.result, 'accept', item.id);
    const changed = ['previous', 'current', 'policy'].filter(field => item[field] !== pair[field]);
    assert.equal(changed.length, 1, item.id);
  }
});

test('every new signature is valid for exactly the input that the vector describes', () => {
  for (const [name, note] of Object.entries(vector.notes)) {
    const {body, lines} = parse(note.noteBase64);
    assert.equal(body, parse(merged[note.tree + 'CheckpointBase64']).body, name);
    assert.equal(lines.length, note.signedLines.length, name);
    const [, size, root] = body.split('\n');
    for (const [index, line] of note.signedLines.entries()) {
      const {name: lineName, value} = lines[index];
      assert.equal(lineName, line.name, name);
      assert.equal(value.subarray(0, 4).toString('hex'), vector.keyIdsHex[line.keyId], name);
      assert.equal(value.readBigUInt64BE(4).toString(), line.timestamp, name);
      const message = line.message === 'note-text' ? Buffer.from(body, 'utf8') : Buffer.concat([
        Buffer.from('subtree/v1\n\0', 'ascii'), opaque(line.cosigner), u64(line.timestamp),
        opaque(line.origin), u64(line.start), u64(size), decode(root)]);
      assert.equal(verify(null, message,
        {key: keys[line.key], context: Buffer.from(line.contextHex, 'hex')},
        value.subarray(12)), true, name);
    }
  }
});

test('the two key ID cases keep the accepted signature bytes', () => {
  const accepted = parse(merged.currentCheckpointBase64).lines[0].value;
  for (const name of ['witnessHint', 'keyIdOverSpki']) {
    const {value} = parse(vector.notes[name].noteBase64).lines[0];
    assert.deepEqual(value.subarray(4), accepted.subarray(4));
    assert.notDeepEqual(value.subarray(0, 4), accepted.subarray(0, 4));
  }
  const der = keys.log.export({type: 'spki', format: 'der'});
  const id = (...parts) => createHash('sha256').update(Buffer.concat(parts.map(part =>
    Buffer.from(part)))).digest('hex').slice(0, 8);
  assert.equal(vector.keyIdsHex.witnessOnLogName,
    id('certconcord/tlog-ml-dsa-87/v1\n', merged.origin, '\n', der));
  assert.equal(vector.keyIdsHex.logOverSpki,
    id(merged.origin, '\n', Buffer.from(merged.signatureTypeHex, 'hex'), der));
});

test('the order check follows both signature checks and the size check', () => {
  const later = cases.get('previous-one-second-later');
  assert.throws(() => run({...later, current: 'otherSigningKey'}),
    /^TypeError: Invalid trusted checkpoint signature$/);
  assert.throws(() => run({previous: 'merged:currentCheckpointBase64',
    current: 'merged:previousCheckpointBase64'}),
  /^TypeError: Previous checkpoint is larger than the current checkpoint$/);
});

test('timestamps are compared as 64-bit integers', () => {
  const highBit = {previous: 'merged:previousCheckpointBase64', current: 'timestampHighBit'};
  const wide = {maxFutureSkew: Number.MAX_SAFE_INTEGER};
  assert.throws(() => run(highBit, wide), /timestamp is in the future/);
  const ordered = run(cases.get('shorter-previous-timestamp'));
  assert.equal(ordered.previousCheckpointTimestamp, '2');
  assert.equal(ordered.checkpointTimestamp, merged.currentTimestamp);
  assert.throws(() => run({previous: 'merged:previousCheckpointBase64', current: 'currentTimeOne'}),
    {message: reasons['checkpoint-order']});
});
