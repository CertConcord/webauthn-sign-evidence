// Builds vectors/log-larger-tree.json: checkpoints and paths of one synthetic log with
// more than 255 entries. The log continues the merged seven entries of
// same-log-append-renewal.json, and the published rule in the vector gives every later
// entry. The checkpoints are signed with the ML-DSA-87 key of
// log-signature-transition.json, whose seed label is published, so the private key is
// public and the signatures are test fixtures only. No Ed25519 signature is made here.
// ML-DSA-87 signing is hedged, so a rebuild yields new, equally valid signatures. An
// optional argument names another output file.
import {createHash, createPrivateKey, createPublicKey, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {restoreSyntheticLogProofArtifact, syntheticJwsLogEntry} from '../reference/log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const transition = load('log-signature-transition.json');
const {origin, keyIdHex, publicKeyRawHex} = transition.mlDsa87Policy;
const sha256 = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest();
const key = createPrivateKey({key: Buffer.concat([
  Buffer.from('3034020100300b060960864801650304031304228020', 'hex'),
  sha256(Buffer.from(transition.mlDsa87SeedLabel, 'utf8'))]), format: 'der', type: 'pkcs8'});
if (createPublicKey(key).export({type: 'spki', format: 'der'}).subarray(-2592)
  .toString('hex') !== publicKeyRawHex) throw new Error('Transition key differs');

const jwsEntry = syntheticJwsLogEntry(Buffer.from(load('optional-jws.json').compactAscii, 'ascii'));
const seven = restoreSyntheticLogProofArtifact(Buffer.from(
  load('same-log-append-renewal.json').appendedProofArtifactBase64, 'base64')).entryBundleBytes;
const merged = [];
for (let offset = 0; offset < seven.length;) {
  const length = seven.readUInt16BE(offset);
  merged.push(seven.subarray(offset + 2, offset + 2 + length));
  offset += 2 + length;
}
if (merged.length !== 7) throw new Error('Merged entries differ');

const large = 2 ** 40 + 2 ** 31 + 44;
const jwsIndexes = [2, 256, 299, large - 1];
const entryLabel = 'CertConcord synthetic log entry ';
const entry = index => index < 7 ? merged[index] : jwsIndexes.includes(index) ? jwsEntry :
  Buffer.from(entryLabel + index, 'utf8');
const node = (left, right) => sha256(Buffer.from([1]), left, right);
const leafHash = index => sha256(Buffer.from([0]), entry(index));
const memo = new Map();
const below = size => {
  let power = 1;
  while (power * 2 < size) power *= 2;
  return power;
};
// RFC 6962 section 2.1: MTH, PATH and SUBPROOF over D[start:end].
function root(start, end) {
  if (end - start === 1) return leafHash(start);
  const name = start + ':' + end;
  if (!memo.has(name)) {
    const split = start + below(end - start);
    memo.set(name, node(root(start, split), root(split, end)));
  }
  return memo.get(name);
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

const u64 = value => {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes;
};
const opaque = value => Buffer.concat([Buffer.from([Buffer.byteLength(value)]), Buffer.from(value)]);
function checkpoint(size, rootHash, timestamp) {
  const signature = sign(null, Buffer.concat([Buffer.from('subtree/v1\n\0', 'ascii'),
    opaque(origin), u64(timestamp), opaque(origin), u64(0), u64(size), rootHash]), key);
  const line = `\u2014 ${origin} ${Buffer.concat([Buffer.from(keyIdHex, 'hex'), u64(timestamp),
    signature]).toString('base64')}\n`;
  return Buffer.from(`${origin}\n${size}\n${rootHash.toString('base64')}\n\n${line}`, 'utf8')
    .toString('base64');
}

const siblingLabels = ['CertConcord synthetic subtree of 2^31 entries v1',
  'CertConcord synthetic subtree of 2^40 entries v1'];
const siblings = siblingLabels.map(label => sha256(Buffer.from(label, 'utf8')));
const lastTile = [large - 44, large];
const largeRoot = siblings.reduce((current, sibling) => node(sibling, current), root(...lastTile));

const sizes = [256, 257, 300, 512, 65537];
const firstTimestamp = Number(transition.nextTimestamp) + 600;
const notes = Object.fromEntries(sizes.map((size, i) =>
  ['size' + size, checkpoint(size, root(0, size), firstTimestamp + 600 * i)]));
notes.sizeLarge = checkpoint(large, largeRoot, firstTimestamp + 3000);
notes.sizeUnsafe = checkpoint(2n ** 53n, siblings[0], firstTimestamp + 3000);

const hex = nodes => nodes.map(value => value.toString('hex'));
const accepted = (id, previous, size, index) => ({id,
  previous: previous === 5 ? 'transition:fiveBoth' : 'size' + previous,
  current: 'size' + size, size, index, inclusionPathHex: hex(inclusion(index, 0, size)),
  consistencyPathHex: hex(consistency(previous, 0, size))});
const vector = {
  scope: 'Synthetic proofs of one entry in a log with more than 255 entries. The checkpoints are signed with the ML-DSA-87 key of log-signature-transition.json, whose private key is public, so they are test fixtures without signer authenticity. The size above 2^32 is a folded path with synthetic siblings, not a built tree. Every timestamp is synthetic.',
  transitionVector: 'log-signature-transition.json',
  privateKeysPublic: true,
  entries: {
    first: 'Entries 0 to 6 are the entries of appendedProofArtifactBase64 in same-log-append-renewal.json.',
    jwsIndexes,
    rule: 'Each other entry is the UTF-8 label followed by its index in decimal digits.',
    label: entryLabel,
  },
  largeSiblingLabels: siblingLabels,
  notes,
  accepted: [
    accepted('one-full-tile', 5, 256, 2),
    accepted('last-tile-of-width-one', 256, 257, 256),
    accepted('entry-in-full-first-tile', 5, 300, 2),
    accepted('entry-in-partial-last-tile', 256, 300, 299),
    accepted('entry-in-full-last-tile', 300, 512, 299),
    accepted('three-tile-levels', 300, 65537, 299),
    {id: 'index-above-32-bits', previous: 'sizeLarge', current: 'sizeLarge', size: large,
      index: large - 1, inclusionPathHex: hex([...inclusion(large - 1, ...lastTile), ...siblings]),
      consistencyPathHex: []},
  ],
  rejected: [
    ['another-tile', 'entry-in-full-last-tile',
      'Logged entry differs from the complete JWS digest entry'],
    ['full-tile-one-hash-short', 'one-full-tile', 'Level-zero full tile has wrong width'],
    ['full-tile-for-partial-tile', 'entry-in-partial-last-tile',
      'Level-zero partial tile has wrong width'],
    ['another-entry-replaced', 'entry-in-full-first-tile',
      'Tile does not reach signed checkpoint root'],
    ['another-entry-replaced-in-one-full-tile', 'one-full-tile',
      'Tile does not reach signed checkpoint root'],
    ['last-path-node-changed', 'entry-in-full-first-tile',
      'Tile does not reach signed checkpoint root'],
    ['first-path-node-changed', 'entry-in-full-first-tile',
      'Inclusion path does not reach signed checkpoint root'],
    ['another-entry-replaced-and-short-path', 'entry-in-full-first-tile', 'Short inclusion path'],
    ['consistency-node-changed', 'three-tile-levels', 'Checkpoint consistency proof failed'],
    ['size-above-safe-integers', 'one-full-tile',
      'Checkpoint size must be a positive safe integer'],
    ['small-tree-another-entry-replaced-and-short-path', null,
      'Tile does not reconstruct signed checkpoint root'],
  ].map(([id, base, error]) => ({id, base, error})),
};
writeFileSync(process.argv[2] ?? new URL('../vectors/log-larger-tree.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n');
