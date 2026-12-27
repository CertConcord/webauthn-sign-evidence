// Builds vectors/log-older-proof-small-trees.json: stored log proofs from trees of five and nine
// entries that are checked against a later accepted checkpoint, and changed nodes of the
// consistency path. The entries are the first of log-larger-tree.json. The checkpoints are signed
// with the ML-DSA-87 key of log-signature-transition.json, whose seed label is published, so the
// private key is public and the signatures are test fixtures only. ML-DSA-87 signing is hedged,
// so a rebuild yields new, equally valid signatures. An optional argument names another output
// file.
import {createHash, createPrivateKey, createPublicKey, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {restoreSyntheticLogProofArtifact, syntheticJwsLogEntry} from '../reference/log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const transition = load('log-signature-transition.json');
const larger = load('log-larger-tree.json');
const {origin, keyIdHex, publicKeyRawHex} = transition.mlDsa87Policy;
const sha256 = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest();
const key = createPrivateKey({key: Buffer.concat([
  Buffer.from('3034020100300b060960864801650304031304228020', 'hex'),
  sha256(Buffer.from(transition.mlDsa87SeedLabel, 'utf8'))]), format: 'der', type: 'pkcs8'});
if (createPublicKey(key).export({type: 'spki', format: 'der'}).subarray(-2592)
  .toString('hex') !== publicKeyRawHex) throw new Error('Transition key differs');

// The entries of the tree, by the rule of log-larger-tree.json.
const seven = restoreSyntheticLogProofArtifact(Buffer.from(
  load('same-log-append-renewal.json').appendedProofArtifactBase64, 'base64'));
const firstSeven = [];
for (let at = 0; at < seven.entryBundleBytes.length;) {
  const end = at + 2 + seven.entryBundleBytes.readUInt16BE(at);
  firstSeven.push(seven.entryBundleBytes.subarray(at + 2, end));
  at = end;
}
const jwsEntry = syntheticJwsLogEntry(Buffer.from(load('optional-jws.json').compactAscii, 'ascii'));
const entryAt = index => index < 7 ? firstSeven[index] :
  larger.entries.jwsIndexes.includes(index) ? jwsEntry : Buffer.from(larger.entries.label + index, 'utf8');
const leafAt = index => sha256(Buffer.from([0]), entryAt(index));

// RFC 9162 section 2.1: the tree hash, the inclusion path and the consistency path.
const below = size => {
  let power = 1;
  while (power * 2 < size) power *= 2;
  return power;
};
function root(start, end) {
  if (end - start === 1) return leafAt(start);
  const split = start + below(end - start);
  return sha256(Buffer.from([1]), root(start, split), root(split, end));
}
function inclusion(index, start, end) {
  if (end - start === 1) return [];
  const split = start + below(end - start);
  return index < split ? [...inclusion(index, start, split), root(split, end)] :
    [...inclusion(index, split, end), root(start, split)];
}
function consistency(old, start, end, known = true) {
  if (old === end) return known ? [] : [root(start, end)];
  const split = start + below(end - start);
  return old <= split ? [...consistency(old, start, split, known), root(split, end)] :
    [...consistency(old, split, end, false), root(start, split)];
}
const inHex = nodes => nodes.map(node => node.toString('hex'));

const u64 = value => {
  const field = Buffer.alloc(8);
  field.writeBigUInt64BE(BigInt(value));
  return field;
};
const opaque = value => Buffer.concat([Buffer.from([Buffer.byteLength(value)]), Buffer.from(value)]);
function note(size, timestamp) {
  const hash = root(0, size);
  const signature = sign(null, Buffer.concat([Buffer.from('subtree/v1\n\0', 'ascii'),
    opaque(origin), u64(timestamp), opaque(origin), u64(0), u64(size), hash]), key);
  const line = Buffer.concat([Buffer.from(keyIdHex, 'hex'), u64(timestamp), signature]).toString('base64');
  return Buffer.from(`${origin}\n${size}\n${hash.toString('base64')}\n\n\u2014 ${origin} ${line}\n`, 'utf8')
    .toString('base64');
}
const LATER = Number(transition.transitionTimestamp), TIME = LATER - 3600;
const notes = {five: note(5, TIME), six: note(6, LATER), nine: note(9, TIME), nineLater: note(9, LATER),
  ten: note(10, LATER), tenAtTheTimeOfNine: note(10, TIME)};

const entryIndex = 2;
const frame = entry => {
  const length = Buffer.alloc(2);
  length.writeUInt16BE(entry.length);
  return Buffer.concat([length, entry]);
};
function artifact(size, checkpointNoteBase64) {
  const indexes = Array.from({length: size}, (_, index) => index);
  return Buffer.from(JSON.stringify({
    format: 'synthetic-one-partial-tile-proof-v1', entryIndex, checkpointNoteBase64,
    entryBundleBase64: Buffer.concat(indexes.map(index => frame(entryAt(index)))).toString('base64'),
    levelZeroTileBase64: Buffer.concat(indexes.map(leafAt)).toString('base64'),
    inclusionPathHex: inHex(inclusion(entryIndex, 0, size)), consistencyPathHex: [],
  }), 'utf8').toString('base64');
}

const from9To10 = inHex(consistency(9, 0, 10));
const [first, ...rest] = from9To10;
const letter = first.search(/[a-f]/);
const item = (id, proof, accepted, consistencyPathHex, expected) =>
  ({id, proof, accepted, consistencyPathHex, expected});
const node = (id, value) => item('node-' + id, 'nine', 'ten', [value, ...rest], 'consistency-node');
const vector = {
  scope: 'Synthetic stored log proofs from small trees checked against a later accepted checkpoint. The checkpoints are signed with the ML-DSA-87 key of log-signature-transition.json, whose private key is public, so they are test fixtures without signer authenticity. Every timestamp is synthetic.',
  transitionVector: 'log-signature-transition.json',
  largerVector: 'log-larger-tree.json',
  privateKeysPublic: true,
  rules: {
    'accepted-not-larger': 'The accepted checkpoint is larger than the checkpoint of the proof.',
    'consistency-node': 'Each node of the consistency path is a string of 64 of the digits 0 to 9 and a to f and nothing else.',
  },
  proofArtifactsBase64: {five: artifact(5, notes.five), nine: artifact(9, notes.nine)},
  notes,
  cases: [
    item('from-9-to-10', 'nine', 'ten', from9To10, 'read'),
    item('from-5-to-6', 'five', 'six', inHex(consistency(5, 0, 6)), 'read'),
    item('from-9-to-10-at-the-same-time', 'nine', 'tenAtTheTimeOfNine', from9To10, 'read'),
    item('same-checkpoint-and-an-empty-path', 'nine', 'nine', [], 'accepted-not-larger'),
    item('same-size-and-root-at-a-later-time', 'nine', 'nineLater', [], 'accepted-not-larger'),
    node('in-upper-case', first.toUpperCase()),
    node('with-one-upper-case-digit',
      first.slice(0, letter) + first[letter].toUpperCase() + first.slice(letter + 1)),
    node('after-0x', '0x' + first),
    node('that-starts-with-0x', '0x' + first.slice(2)),
    node('after-a-space', ' ' + first),
    node('before-a-space', first + ' '),
    node('before-a-line-feed', first + '\n'),
    node('of-31-bytes', first.slice(0, 62)),
    node('of-33-bytes', first + '00'),
    node('with-arabic-digits', '\u0661\u0662' + first.slice(2)),
  ],
};
const written = JSON.stringify(vector, null, 2).replace(/[\u007f-\uffff]/g,
  character => '\\u' + character.charCodeAt(0).toString(16).padStart(4, '0'));
writeFileSync(process.argv[2] ?? new URL('../vectors/log-older-proof-small-trees.json', import.meta.url),
  written + '\n');
