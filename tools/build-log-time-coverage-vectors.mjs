// Builds vectors/log-time-coverage.json: ML-DSA-87 checkpoints of a synthetic log whose
// entries fix records with a classical signature. The log key comes from a published seed
// label, so its private key is public and the signatures are test fixtures only. ML-DSA-87
// signing is hedged, so a rebuild yields new, equally valid signatures. An optional
// argument names another output file.
import {createHash, createPrivateKey, createPublicKey, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {mlDsa87SignedNoteKeyId, syntheticJwsLogEntry, syntheticRecordLogEntry}
  from '../reference/log-proof.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const sha256 = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest();
const node = (left, right) => sha256(Buffer.from([1]), left, right);
const hexes = list => list.map(item => item.toString('hex'));
const seconds = text => Date.parse(text) / 1000;

const operation = read('operation-evidence.json');
const jws = JSON.parse(read('optional-jws.json'));
const origin = JSON.parse(read('log-test-policy.json')).origin;
const seedLabels = {
  log: 'CertConcord ML-DSA-87 synthetic log time coverage v1',
  other: 'CertConcord ML-DSA-87 synthetic log time coverage other key v1',
};
const keys = Object.fromEntries(Object.entries(seedLabels).map(([name, label]) => {
  const key = createPrivateKey({key: Buffer.concat([
    Buffer.from('3034020100300b060960864801650304031304228020', 'hex'),
    sha256(Buffer.from(label, 'utf8'))]), format: 'der', type: 'pkcs8'});
  const raw = createPublicKey(key).export({type: 'spki', format: 'der'}).subarray(-2592);
  return [name, {key, keyIdHex: mlDsa87SignedNoteKeyId(origin, raw).toString('hex'),
    publicKeyRawHex: raw.toString('hex')}];
}));

// Records that the log entries fix.
const changed = change => {
  const record = JSON.parse(operation);
  change(record);
  return Buffer.from(JSON.stringify(record), 'utf8');
};
const signature = Buffer.from(JSON.parse(operation).signingOperation.signatureHex, 'hex');
const records = {
  signatureOnly: ['the 64 signature bytes', signature],
  withoutKey: ['operation-evidence.json without keyGeneration.cosePublicKeyHex',
    changed(record => { delete record.keyGeneration.cosePublicKeyHex; })],
  withoutSignedContent: ['operation-evidence.json without signingOperation.tbsHex',
    changed(record => { delete record.signingOperation.tbsHex; })],
  otherSignature: ['operation-evidence.json with signatureHex of optional-jws.json',
    changed(record => { record.signingOperation.signatureHex = jws.signatureHex; })],
};
const entryOf = name => name === 'jws' ? syntheticJwsLogEntry(Buffer.from(jws.compactAscii)) :
  syntheticRecordLogEntry(name === 'operation' ? operation : records[name][1]);

const u64 = value => {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes;
};
const opaque = Buffer.concat([Buffer.from([origin.length]), Buffer.from(origin, 'ascii')]);
function checkpoint(size, root, time) {
  const message = Buffer.concat([Buffer.from('subtree/v1\n\0', 'ascii'), opaque, u64(time), opaque,
    u64(0), u64(size), root]);
  const line = Buffer.concat([Buffer.from(keys.log.keyIdHex, 'hex'), u64(time),
    sign(null, message, keys.log.key)]);
  return Buffer.from(`${origin}\n${size}\n${root.toString('base64')}\n\n\u2014 ${origin} ` +
    `${line.toString('base64')}\n`, 'utf8').toString('base64');
}

// A log of three and then five entries. The entry at entryIndex fixes the named record.
function proof(covered, previousTime, time, entryIndex = 4) {
  const entries = [0, 1, 2, 3, 4].map(index => index === entryIndex ? entryOf(covered) :
    syntheticRecordLogEntry(Buffer.from(`unrelated record ${index}`, 'ascii')));
  const leaves = entries.map(entry => sha256(Buffer.from([0]), entry));
  const [left, right] = [node(leaves[0], leaves[1]), node(leaves[2], leaves[3])];
  const four = node(left, right);
  const inclusion = {1: [leaves[0], right, leaves[4]], 3: [leaves[2], left, leaves[4]], 4: [four]};
  const [previousAt, at] = [previousTime, time].map(value => value && seconds(value));
  return {covered, entryIndex, previousTime, time,
    previousCheckpointBase64: checkpoint(3, node(left, leaves[2]), previousAt),
    checkpointNoteBase64: checkpoint(5, node(four, leaves[4]), at),
    entryBundleBase64: Buffer.concat(entries.flatMap(entry =>
      [Buffer.from([0, entry.length]), entry])).toString('base64'),
    levelZeroTileBase64: Buffer.concat(leaves).toString('base64'),
    inclusionPathHex: hexes(inclusion[entryIndex]),
    consistencyPathHex: hexes([leaves[2], leaves[3], left, leaves[4]])};
}
const [early, before] = ['2026-11-30T00:00:00Z', '2026-12-01T00:00:00Z'];
const after = '2026-12-03T00:00:00Z';
const ordinary = proof('operation', early, before);
const damaged = structuredClone(ordinary);
damaged.consistencyPathHex[2] = damaged.consistencyPathHex[2].replace(/^./, first =>
  (parseInt(first, 16) ^ 1).toString(16));
const proofs = {
  ordinary,
  damagedConsistencyPath: damaged,
  timestampZero: proof('operation', 0, 0),
  ...Object.fromEntries(['jws', ...Object.keys(records)].map(name =>
    [name, proof(name, early, before)])),
  twoSecondsBefore: proof('operation', early, '2026-12-01T23:59:58Z'),
  oneSecondBefore: proof('operation', early, '2026-12-01T23:59:59Z'),
  onlyInTheLargerTree: proof('operation', before, after),
  indexEqualsThePreviousSize: proof('operation', before, after, 3),
  inThePreviousTree: proof('operation', before, after, 1),
};

const source = {key: 'log', accuracyMicros: 1000000, operatorIndependent: true};
const item = (id, expected, proofName = 'ordinary', timeSource = source) =>
  ({id, proof: proofName, timeSource, expected});
const {accuracyMicros, ...withoutAccuracy} = source;
const late = 'not-before-the-deadline';
const content = 'content-not-covered';
const vector = {
  scope: 'Synthetic ML-DSA-87 checkpoints of a log whose entries fix records with a classical signature. The log key derives from the published seed label below, so its private key is public and the signatures are test fixtures without signer authenticity. Every checkpoint time is synthetic and earlier than checkpointsGeneratedOn. expected states whether the listed signature counts after the deadline, or the first reason why it does not. The decision belongs to the example caller of the test.',
  seedLabels,
  privateKeysPublic: true,
  timesAreSynthetic: true,
  checkpointsGeneratedOn: new Date().toISOString().slice(0, 10),
  classicalDeadline: '2026-12-02T00:00:00Z',
  verificationTime: '2026-12-24T00:00:00Z',
  origin,
  keys: Object.fromEntries(Object.entries(keys).map(([name, {keyIdHex, publicKeyRawHex}]) =>
    [name, {keyIdHex, publicKeyRawHex}])),
  covered: {
    operation: {content: 'the exact bytes of operation-evidence.json'},
    jws: {content: 'compactAscii of optional-jws.json, by the entry for a compact JWS'},
    ...Object.fromEntries(Object.entries(records).map(([name, [text, bytes]]) =>
      [name, {content: text, bytesBase64: bytes.toString('base64')}])),
  },
  proofs,
  cases: [
    item('record-entry', 'counts'),
    item('log-key-only', 'not-a-time-source', 'ordinary', null),
    item('another-key-is-the-source', 'not-a-time-source', 'ordinary', {...source, key: 'other'}),
    item('operator-not-independent', 'operator-not-independent', 'ordinary',
      {...source, operatorIndependent: false}),
    item('ed25519-log', 'not-ml-dsa-87', 'log-proof.json', {...source, key: 'log-test-policy.json'}),
    item('timestamp-zero', 'proof-refused', 'timestampZero'),
    item('damaged-consistency-path', 'proof-refused', 'damagedConsistencyPath'),
    item('jws-entry', content, 'jws'),
    item('signature-only', content, 'signatureOnly'),
    item('record-without-the-key', content, 'withoutKey'),
    item('record-without-the-signed-content', content, 'withoutSignedContent'),
    item('another-signature', content, 'otherSignature'),
    item('no-accuracy', 'accuracy-not-configured', 'ordinary', withoutAccuracy),
    item('accuracy-below-one-second', 'accuracy-below-one-second', 'ordinary',
      {...source, accuracyMicros: 999999}),
    item('last-second-that-counts', 'counts', 'twoSecondsBefore'),
    item('reaches-the-deadline', late, 'oneSecondBefore'),
    item('larger-accuracy-reaches-the-deadline', late, 'twoSecondsBefore',
      {...source, accuracyMicros: 2000000}),
    item('only-in-the-larger-tree', late, 'onlyInTheLargerTree'),
    item('index-equals-the-previous-size', late, 'indexEqualsThePreviousSize'),
    item('in-the-previous-tree', 'counts', 'inThePreviousTree'),
  ],
  entries: [
    ...[['text-that-is-no-jws', 'jws', '6e6f742061204a5753'], ['one-nul-byte', 'jws', '00'],
      ['record-byte-80', 'record', '80']].map(([id, kind, hex]) => {
      const bytes = Buffer.from(hex, 'hex');
      const entry = kind === 'jws' ? syntheticJwsLogEntry(bytes) : syntheticRecordLogEntry(bytes);
      return {id, kind, hex, result: 'accepted', expected: entry.toString('hex')};
    }),
    {id: 'empty-record', kind: 'record', hex: '', result: 'refused', rule: 'record-length'},
  ],
};
writeFileSync(process.argv[2] ?? new URL('../vectors/log-time-coverage.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
