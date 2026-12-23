// Builds vectors/log-ml-dsa-87-checkpoint-rejections.json from the merged
// checkpoints in vectors/log-ml-dsa-87-checkpoint.json, which stay unchanged.
// All keys come from published seed labels, so their private keys are public and
// the signatures are test fixtures only. ML-DSA signing is hedged, so a rebuild
// yields new signatures with the same results.
import {createHash, createPrivateKey, createPublicKey, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {mlDsa87SignedNoteKeyId} from '../reference/log-proof.mjs';

const merged = JSON.parse(readFileSync(
  new URL('../vectors/log-ml-dsa-87-checkpoint.json', import.meta.url), 'utf8'));
const sha256 = (...parts) => createHash('sha256').update(Buffer.concat(
  parts.map(part => Buffer.from(part)))).digest();
const seedLabels = {
  log: merged.mlDsa87SeedLabel,
  otherMlDsa87: 'CertConcord other ML-DSA-87 key under the synthetic log key ID v1',
  mlDsa44: 'CertConcord ML-DSA-44 key under an ML-DSA-87 log policy v1',
};
const witnessName = 'witness.example/synthetic';
const otherOrigin = 'example.invalid/other-synthetic-log';

function seededKey(label, parameterSet) {
  return createPrivateKey({key: Buffer.concat([
    Buffer.from(`3034020100300b06096086480165030403${parameterSet}04228020`, 'hex'),
    sha256(Buffer.from(label, 'utf8'))]), format: 'der', type: 'pkcs8'});
}
const keys = {log: seededKey(seedLabels.log, '13'),
  otherMlDsa87: seededKey(seedLabels.otherMlDsa87, '13'),
  mlDsa44: seededKey(seedLabels.mlDsa44, '11')};
const spki = key => createPublicKey(key).export({type: 'spki', format: 'der'});
const rawKey = key => spki(key).subarray(22);
if (rawKey(keys.log).toString('hex') !== merged.publicKeyRawHex) throw new Error('Log key differs');

const origin = merged.origin;
const type = Buffer.from(merged.signatureTypeHex, 'hex');
const keyIds = {
  log: mlDsa87SignedNoteKeyId(origin, rawKey(keys.log)),
  // Witness lines hash type text, name and DER SPKI instead of the log key ID input.
  witnessOnLogName: sha256('certconcord/tlog-ml-dsa-87/v1\n', origin, '\n', spki(keys.log)).subarray(0, 4),
  witness: sha256('certconcord/tlog-ml-dsa-87/v1\n', witnessName, '\n',
    spki(keys.otherMlDsa87)).subarray(0, 4),
  logOverSpki: sha256(origin, '\n', type, spki(keys.log)).subarray(0, 4),
  mlDsa44: sha256(origin, '\n', Buffer.from([0x06]), rawKey(keys.mlDsa44)).subarray(0, 4),
};
if (keyIds.log.toString('hex') !== merged.keyIdHex) throw new Error('Log key ID differs');
if (new Set(Object.values(keyIds).map(id => id.toString('hex'))).size !== 5)
  throw new Error('Key IDs collide');

const text = note => {
  const value = Buffer.from(note, 'base64').toString('utf8');
  return value.slice(0, value.lastIndexOf('\n\n') + 1);
};
const bodies = {previous: text(merged.previousCheckpointBase64),
  current: text(merged.currentCheckpointBase64)};
const previousTime = Number(merged.previousTimestamp);
const currentTime = Number(merged.currentTimestamp);

function u64(value) {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes;
}
function opaque(value) {
  const bytes = Buffer.from(value, 'utf8');
  return Buffer.concat([Buffer.from([bytes.length]), bytes]);
}

// Every line starts from the correct log signature and changes the named fields.
function signedLine(tree, timestamp, changes = {}) {
  const line = {name: origin, keyId: 'log', key: 'log', message: 'cosigned-subtree',
    cosigner: origin, origin, start: 0, timestamp: String(timestamp), contextHex: '', ...changes};
  const [, size, root] = bodies[tree].split('\n');
  const message = line.message === 'note-text' ? Buffer.from(bodies[tree], 'utf8') :
    Buffer.concat([Buffer.from('subtree/v1\n\0', 'ascii'), opaque(line.cosigner),
      u64(line.timestamp), opaque(line.origin), u64(line.start), u64(size),
      Buffer.from(root, 'base64')]);
  const signature = sign(null, message,
    {key: keys[line.key], context: Buffer.from(line.contextHex, 'hex')});
  return {...line, valueBase64: Buffer.concat(
    [keyIds[line.keyId], u64(line.timestamp), signature]).toString('base64')};
}

// Keep the merged signature bytes and replace only the four key ID bytes.
function relabelled(keyId) {
  const value = Buffer.from(merged.currentCheckpointBase64, 'base64').toString('utf8');
  const bytes = Buffer.from(value.slice(value.lastIndexOf(' ') + 1, -1), 'base64');
  keyIds[keyId].copy(bytes);
  return {name: origin, keyId, key: 'log', message: 'cosigned-subtree', cosigner: origin,
    origin, start: 0, timestamp: merged.currentTimestamp, contextHex: '',
    valueBase64: bytes.toString('base64')};
}

const note = (tree, ...lines) => ({tree, signedLines: lines.map(({valueBase64, ...line}) => line),
  noteBase64: Buffer.from(`${bodies[tree]}\n${lines.map(line =>
    `\u2014 ${line.name} ${line.valueBase64}\n`).join('')}`, 'utf8').toString('base64')});
const witnessLine = signedLine('current', currentTime,
  {name: witnessName, keyId: 'witness', key: 'otherMlDsa87', cosigner: witnessName});
const current = changes => note('current', signedLine('current', currentTime, changes));

const notes = {
  witnessHint: note('current', relabelled('witnessOnLogName')),
  keyIdOverSpki: note('current', relabelled('logOverSpki')),
  contextOneByte: current({contextHex: '78'}),
  mlDsa44Signature: current({key: 'mlDsa44'}),
  signsNoteText: current({message: 'note-text'}),
  otherCosignerName: current({cosigner: witnessName}),
  otherLogOrigin: current({origin: otherOrigin}),
  startOne: current({start: 1}),
  otherSigningKey: current({key: 'otherMlDsa87'}),
  timestampHighBit: note('current', signedLine('current', 2n ** 63n)),
  repeatedLogLine: note('current', signedLine('current', currentTime),
    signedLine('current', currentTime)),
  logAndWitnessLines: note('current', signedLine('current', currentTime), witnessLine),
  currentTimeOne: note('current', signedLine('current', 1)),
  previousTimeOne: note('previous', signedLine('previous', 1)),
  previousTimeTwo: note('previous', signedLine('previous', 2)),
  previousTimeZero: note('previous', signedLine('previous', 0)),
  previousFuture: note('previous', signedLine('previous', merged.at + 31)),
  previousSameTime: note('previous', signedLine('previous', currentTime)),
  previousOneSecondLater: note('previous', signedLine('previous', currentTime + 1)),
};

const accept = (id, change, previous = 'merged:previousCheckpointBase64',
  currentNote = 'merged:currentCheckpointBase64') =>
  ({id, change, previous, current: currentNote, expected: {result: 'accept'}});
const reject = (id, pairedWith, change, reason, where) => ({id, pairedWith, change,
  previous: 'merged:previousCheckpointBase64', current: 'merged:currentCheckpointBase64',
  ...where, expected: {result: 'reject', reason}});

const vector = {
  scope: 'Rejected ML-DSA-87 log checkpoints, each paired with an accepted one, over the checkpoints of log-ml-dsa-87-checkpoint.json. All keys derive from published seed labels, so every signature is a test fixture without signer authenticity. The reason labels belong to this corpus; the verifier reports error text and defines no result codes.',
  source: merged.sources.cosignature,
  mergedVector: 'log-ml-dsa-87-checkpoint.json',
  privateKeysPublic: true,
  seedLabels,
  witnessName,
  otherOrigin,
  keyIdsHex: Object.fromEntries(Object.entries(keyIds).map(([name, id]) => [name, id.toString('hex')])),
  otherMlDsa87PublicKeyRawHex: rawKey(keys.otherMlDsa87).toString('hex'),
  mlDsa44PublicKeyRawHex: rawKey(keys.mlDsa44).toString('hex'),
  notes,
  cases: [
    accept('merged-pair', 'none'),
    accept('merged-skew-edge', 'current timestamp at the permitted future skew',
      undefined, 'merged:edgeFutureCheckpointBase64'),
    accept('witness-line-beside-log-line', 'an additional line of another cosigner',
      undefined, 'logAndWitnessLines'),
    accept('timestamps-one', 'both timestamps are 1', 'previousTimeOne', 'currentTimeOne'),
    accept('shorter-previous-timestamp', 'previous timestamp 2 has fewer digits', 'previousTimeTwo'),
    accept('equal-timestamps', 'previous timestamp equals the current one', 'previousSameTime'),
    reject('witness-hint-on-log-line', 'merged-pair', 'key ID computed as for a witness line',
      'no-trusted-signature', {current: 'witnessHint'}),
    reject('key-id-over-spki', 'merged-pair', 'key ID computed over the DER SPKI',
      'no-trusted-signature', {current: 'keyIdOverSpki'}),
    reject('nonempty-context', 'merged-pair', 'one-byte signature context',
      'invalid-signature', {current: 'contextOneByte'}),
    reject('ml-dsa-44-signature', 'merged-pair', 'ML-DSA-44 signature under the trusted key ID',
      'invalid-signature', {current: 'mlDsa44Signature'}),
    reject('ml-dsa-44-policy-key', 'merged-pair', 'policy key and key ID are ML-DSA-44', 'key-size',
      {policy: {publicKeyRawHex: 'mlDsa44PublicKeyRawHex', keyIdHex: 'mlDsa44'}}),
    reject('signs-note-text', 'merged-pair', 'signs the checkpoint text',
      'invalid-signature', {current: 'signsNoteText'}),
    reject('other-cosigner-name', 'merged-pair', 'signed cosigner name',
      'invalid-signature', {current: 'otherCosignerName'}),
    reject('other-log-origin', 'merged-pair', 'signed log origin',
      'invalid-signature', {current: 'otherLogOrigin'}),
    reject('start-one', 'merged-pair', 'signed start is 1',
      'invalid-signature', {current: 'startOne'}),
    reject('other-signing-key', 'merged-pair', 'another ML-DSA-87 key under the trusted key ID',
      'invalid-signature', {current: 'otherSigningKey'}),
    reject('timestamp-high-bit', 'merged-skew-edge', 'current timestamp is 2^63',
      'timestamp-future', {current: 'timestampHighBit'}),
    reject('repeated-log-line', 'witness-line-beside-log-line',
      'the additional line repeats the log identity', 'duplicate-identity', {current: 'repeatedLogLine'}),
    reject('previous-timestamp-zero', 'merged-pair', 'previous timestamp is zero',
      'timestamp-zero', {previous: 'previousTimeZero'}),
    reject('previous-timestamp-future', 'merged-pair', 'previous timestamp is past the permitted skew',
      'timestamp-future', {previous: 'previousFuture'}),
    reject('previous-one-second-later', 'equal-timestamps',
      'previous timestamp is one second after the current one', 'checkpoint-order',
      {previous: 'previousOneSecondLater'}),
  ],
};
if (previousTime >= currentTime) throw new Error('Merged checkpoint times are not in order');
writeFileSync(new URL('../vectors/log-ml-dsa-87-checkpoint-rejections.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n');
