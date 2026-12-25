// Builds vectors/log-record-older.json: stored proofs of a record entry after the verifier
// has accepted a larger checkpoint, or after the log has changed its ML-DSA-87 key. The keys
// come from published seed labels, so the private keys are public and the signatures are
// test fixtures only. ML-DSA-87 signing is hedged, so a rebuild yields new, equally valid
// signatures. An optional argument names another output file.
import {createHash, createPrivateKey, createPublicKey, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {mlDsa87SignedNoteKeyId, syntheticJwsLogEntry, syntheticRecordLogEntry}
  from '../reference/log-proof.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const sha256 = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest();
const node = (left, right) => sha256(Buffer.from([1]), left, right);
const hexes = list => list.map(item => item.toString('hex'));
const origin = JSON.parse(read('log-test-policy.json')).origin;
const seedLabels = {
  old: 'CertConcord ML-DSA-87 synthetic log record proof old key v1',
  new: 'CertConcord ML-DSA-87 synthetic log record proof new key v1',
};
const keys = Object.fromEntries(Object.entries(seedLabels).map(([name, label]) => {
  const key = createPrivateKey({key: Buffer.concat([
    Buffer.from('3034020100300b060960864801650304031304228020', 'hex'),
    sha256(Buffer.from(label, 'utf8'))]), format: 'der', type: 'pkcs8'});
  const raw = createPublicKey(key).export({type: 'spki', format: 'der'}).subarray(-2592);
  return [name, {key, keyIdHex: mlDsa87SignedNoteKeyId(origin, raw).toString('hex'),
    publicKeyRawHex: raw.toString('hex')}];
}));

// The operation record is logged three times, and the compact JWS once.
const operation = syntheticRecordLogEntry(read('operation-evidence.json'));
const jws = syntheticJwsLogEntry(Buffer.from(JSON.parse(read('optional-jws.json')).compactAscii));
const unrelated = index => syntheticRecordLogEntry(Buffer.from(`unrelated record ${index}`, 'ascii'));
const tree = last => {
  const entries = [unrelated(0), operation, jws, operation, operation, unrelated(5), unrelated(last)];
  const leaves = entries.map(entry => sha256(Buffer.from([0]), entry));
  const [a, b, c] = [0, 2, 4].map(index => node(leaves[index], leaves[index + 1]));
  const four = node(a, b);
  return {entries, leaves, a, b, c, four, roots: {3: node(a, leaves[2]), 5: node(four, leaves[4]),
    7: node(four, node(c, leaves[6]))}};
};
const log = tree(6);
const {leaves, a, b, c, four} = log;
const inclusion = {
  '5/1': [leaves[0], b, leaves[4]], '5/2': [leaves[3], a, leaves[4]],
  '5/3': [leaves[2], a, leaves[4]], '5/4': [four], '7/4': [leaves[5], leaves[6], four],
};
const proofs = Object.fromEntries(Object.entries(inclusion).map(([name, path]) => {
  const [size, entryIndex] = name.split('/').map(Number);
  return [name, {entryIndex, entryBundleBase64: Buffer.concat(log.entries.slice(0, size)
    .flatMap(entry => [Buffer.from([0, entry.length]), entry])).toString('base64'),
  levelZeroTileBase64: Buffer.concat(leaves.slice(0, size)).toString('base64'),
  inclusionPathHex: hexes(path)}];
}));
const consistencyPathsHex = {
  '3-5': hexes([leaves[2], leaves[3], a, leaves[4]]), '5-5': [],
  '5-7': hexes([leaves[4], leaves[5], leaves[6], four]),
};

const u64 = value => {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes;
};
const opaque = Buffer.concat([Buffer.from([origin.length]), Buffer.from(origin, 'ascii')]);
// The name of a note gives its tree and the time of each key.
const notes = {};
function note(name, times) {
  const size = Number(name[0]);
  const root = (name === '7 of another tree' ? tree(7) : log).roots[size];
  const id = [name, ...Object.entries(times).map(([key, time]) => `${key} ${time}`)].join(', ');
  notes[id] ??= Buffer.from(`${origin}\n${size}\n${root.toString('base64')}\n\n` +
    Object.entries(times).map(([key, time]) => {
      const at = u64(Date.parse(`2026-${time}Z`) / 1000);
      const message = Buffer.concat([Buffer.from('subtree/v1\n\0', 'ascii'), opaque, at, opaque,
        u64(0), u64(size), root]);
      return `\u2014 ${origin} ${Buffer.concat([Buffer.from(keys[key].keyIdHex, 'hex'), at,
        sign(null, message, keys[key].key)]).toString('base64')}\n`;
    }).join(''), 'utf8').toString('base64');
  return id;
}

const source = {accuracyMicros: 1000000, operatorIndependent: true};
const both = {old: source, new: source};
const {accuracyMicros, ...withoutAccuracy} = source;
const [nov30, dec1, dec3, dec10] = ['11-30T00:00:00', '12-01T00:00:00', '12-03T00:00:00',
  '12-10T00:00:00'];
const late = 'not-before-the-deadline';
const none = 'not-a-time-source';
const refused = rule => ({expected: 'proof-refused', rule});

const older = (id, from, to, result, {proof = '5/4', sources = both, ...rest} = {}) => ({id,
  function: 'record', covered: 'operation', ...rest, sources,
  oldKey: {call: 'older', proof, from, to}, ...(typeof result === 'string' ? {expected: result} : result)});
const [five1, five3, seven10] = [note('5', {old: dec1}), note('5', {old: dec3}), note('7', {old: dec10})];

// By default the old key goes from size three to five and the new key from five to seven.
function change(id, [three, fiveOld, fiveNew, seven], result, options = {}) {
  const {index = 4, sources = both, tiled = false, oldFrom, newFrom, ...rest} = options;
  const common = note('5', {old: fiveOld, new: fiveNew});
  return {id, function: 'record', covered: 'operation', ...rest, sources,
    oldKey: {call: 'tiled', proof: `5/${index}`, from: oldFrom ?? note('3', {old: three}), to: common},
    newKey: {call: tiled ? 'tiled' : 'older', proof: `${tiled ? 7 : 5}/${index}`,
      from: newFrom ?? common, to: note('7', {new: seven})},
    ...(Array.isArray(result) ? {expected: {oldKey: result[0], newKey: result[1]}} : result)};
}
const usual = [nov30, dec1, dec3, dec10];
const earlyNew = [nov30, dec1, dec1, dec10];
const second = [dec1, dec3, dec3, dec10];
const hour = value => `11-30T0${value}:00:00`;
const vector = {
  scope: 'Stored proofs of the log entry of operation-evidence.json, verified after a larger checkpoint is accepted or after the log has changed its ML-DSA-87 key. The keys derive from the published seed labels below, so their private keys are public and the signatures are test fixtures without signer authenticity. Every checkpoint time is synthetic and earlier than checkpointsGeneratedOn. expected states for each key whether its time covers the Ed25519 signature of the record after the deadline, or the first reason why it does not; the signature counts if one key covers it. The decision belongs to the example caller of the test.',
  seedLabels,
  privateKeysPublic: true,
  timesAreSynthetic: true,
  checkpointsGeneratedOn: new Date().toISOString().slice(0, 10),
  classicalDeadline: '2026-12-02T00:00:00Z',
  verificationTime: '2026-12-24T00:00:00Z',
  origin,
  keys: Object.fromEntries(Object.entries(keys).map(([name, {keyIdHex, publicKeyRawHex}]) =>
    [name, {keyIdHex, publicKeyRawHex}])),
  proofs,
  consistencyPathsHex,
  notes,
  older: [
    older('older-before', five1, seven10, 'counts'),
    older('older-after', five3, seven10, late),
    older('older-reaches-the-deadline', note('5', {old: '12-01T23:59:59'}), seven10, late),
    older('older-not-a-source', five1, seven10, none, {sources: {...both, old: null}}),
    older('accepted-earlier', five3, note('7', {old: dec1}), refused('checkpoint-order')),
    older('accepted-another-tree', five1, note('7 of another tree', {old: dec10}),
      refused('consistency')),
    older('accepted-not-larger', five1, note('5', {old: dec10}), refused('accepted-not-larger')),
    older('index-equals-the-size', five1, seven10, refused('entry-index'), {entryIndex: 5}),
    older('older-jws-entry', five1, seven10, refused('another-entry'),
      {proof: '5/2', covered: 'jws'}),
    older('older-jws-function', five1, seven10, refused('another-entry'), {function: 'jws'}),
  ],
  changes: [
    change('old-key-covers', usual, ['counts', late]),
    change('old-key-withdrawn', usual, [none, late], {sources: {...both, old: null}}),
    change('only-the-old-key', usual, ['counts', none], {sources: {...both, new: null}}),
    change('no-source', usual, [none, none], {sources: {old: null, new: null}}),
    change('old-key-without-accuracy', usual, ['accuracy-not-configured', late],
      {sources: {...both, old: withoutAccuracy}}),
    change('new-key-accuracy-too-small', usual, ['counts', 'accuracy-below-one-second'],
      {sources: {...both, new: {...source, accuracyMicros: 999999}}}),
    change('each-key-has-its-own-accuracy', [nov30, '12-01T23:59:58', '12-01T23:59:58', dec10],
      [late, 'counts'], {sources: {...both, old: {...source, accuracyMicros: 2000000}}}),
    change('old-operator-not-independent', usual, ['operator-not-independent', late],
      {sources: {...both, old: {...source, operatorIndependent: false}}}),
    change('new-operator-not-independent', earlyNew, ['counts', 'operator-not-independent'],
      {sources: {...both, new: {...source, operatorIndependent: false}}}),
    change('new-key-covers', earlyNew, [none, 'counts'], {sources: {...both, old: null}}),
    change('new-step-tiled', earlyNew, [none, 'counts'],
      {sources: {...both, old: null}, tiled: true}),
    change('only-in-the-second-checkpoint', second, [late, late]),
    change('index-equals-the-first-size', second, [late, late], {index: 3}),
    change('in-the-first-checkpoint', second, ['counts', late], {index: 1}),
    change('order-first-first', [hour(3), hour(4), hour(2), hour(5)], refused('order-across-keys')),
    change('order-last-last', [hour(1), hour(5), hour(2), hour(4)], refused('order-across-keys')),
    change('order-first-last', [null, hour(1), hour(2), hour(4)], refused('order-across-keys'),
      {oldFrom: note('5', {old: hour(5)})}),
    change('two-common-checkpoints', usual, refused('common-checkpoint'),
      {newFrom: note('5', {new: dec3})}),
    change('change-jws-entry', usual, refused('another-entry'), {index: 2, covered: 'jws'}),
    change('change-jws-function', usual, refused('another-entry'), {function: 'jws'}),
  ],
};
writeFileSync(process.argv[2] ?? new URL('../vectors/log-record-older.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
