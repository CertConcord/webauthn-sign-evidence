// Builds vectors/log-older-proof.json: stored log proofs that are checked against a
// later accepted checkpoint. Every checkpoint but one comes from an earlier vector. The
// new one signs the other seven-entry tree of same-log-split-view.json with the ML-DSA-87
// key of log-signature-transition.json, whose seed label is published, so the private key
// is public and the signature is a test fixture only. No Ed25519 signature is made here.
// ML-DSA-87 signing is hedged, so a rebuild yields a new, equally valid signature. An
// optional argument names another output file.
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

const artifact = value => restoreSyntheticLogProofArtifact(Buffer.from(value, 'base64'));
const stored = {
  five: artifact(load('log-proof.json').proofArtifactBase64),
  seven: artifact(load('same-log-append-renewal.json').appendedProofArtifactBase64),
  fork: artifact(load('same-log-split-view.json').forkProofArtifactBase64),
};

// The tree of log-larger-tree.json, for the one path that no earlier vector has.
const jwsEntry = syntheticJwsLogEntry(Buffer.from(load('optional-jws.json').compactAscii, 'ascii'));
const tile = stored.seven.levelZeroTileBytes;
const leafAt = index => index < 7 ? tile.subarray(32 * index, 32 * index + 32) :
  sha256(Buffer.from([0]), larger.entries.jwsIndexes.includes(index) ? jwsEntry :
    Buffer.from(larger.entries.label + index, 'utf8'));
const below = size => {
  let power = 1;
  while (power * 2 < size) power *= 2;
  return power;
};
// RFC 6962 section 2.1: MTH and SUBPROOF over D[start:end].
function root(start, end) {
  if (end - start === 1) return leafAt(start);
  const split = start + below(end - start);
  return sha256(Buffer.from([1]), root(start, split), root(split, end));
}
function consistency(old, start, end, known = true) {
  if (old === end) return known ? [] : [root(start, end)];
  const split = start + below(end - start);
  return old <= split ? [...consistency(old, start, split, known), root(split, end)] :
    [...consistency(old, split, end, false), root(start, split)];
}
const largerPath = id => larger.accepted.find(item => item.id === id).consistencyPathHex;
const paths = {
  from3To5: stored.five.consistencyPathHex,
  from5To7: stored.seven.consistencyPathHex,
  from5To300: largerPath('entry-in-full-first-tile'),
  from7To300: consistency(7, 0, 300).map(node => node.toString('hex')),
  from256To300: largerPath('entry-in-partial-last-tile'),
  from300To65537: largerPath('three-tile-levels'),
};

const u64 = value => {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes;
};
const opaque = value => Buffer.concat([Buffer.from([Buffer.byteLength(value)]), Buffer.from(value)]);
// The time equals that of the accepted size-300 checkpoint, so only the root differs
// from a checkpoint that the order rule accepts.
const note300 = Buffer.from(larger.notes.size300, 'base64').toString('utf8');
const timestamp = Buffer.from(note300.trimEnd().split(' ').at(-1), 'base64').readBigUInt64BE(4);
const forkRoot = Buffer.from(stored.fork.checkpointNoteBytes.toString('utf8').split('\n')[2], 'base64');
const signature = sign(null, Buffer.concat([Buffer.from('subtree/v1\n\0', 'ascii'),
  opaque(origin), u64(timestamp), opaque(origin), u64(0), u64(7), forkRoot]), key);
const line = Buffer.concat([Buffer.from(keyIdHex, 'hex'), u64(timestamp), signature]);
const sevenOtherTree = Buffer.from(
  `${origin}\n7\n${forkRoot.toString('base64')}\n\n\u2014 ${origin} ${line.toString('base64')}\n`,
  'utf8').toString('base64');

const [ed, ml] = ['ed25519-external', 'ml-dsa-87'];
const item = (id, scheme, proof, note, accepted, path, more = {}) =>
  ({id, scheme, proof, note, accepted, path, ...more});
const partial = 'larger:entry-in-partial-last-tile';
const sizeError = 'Accepted checkpoint is not larger than the checkpoint of the proof';
const absent = 'No trusted checkpoint signature';
const vector = {
  scope: 'Synthetic stored log proofs checked against a later accepted checkpoint. The one new checkpoint is signed with the ML-DSA-87 key of log-signature-transition.json, whose private key is public, so it is a test fixture without signer authenticity. Every timestamp is synthetic.',
  transitionVector: 'log-signature-transition.json',
  largerVector: 'log-larger-tree.json',
  privateKeysPublic: true,
  proofs: {
    three: 'The first three entries of proofArtifactBase64 in log-proof.json, with the entry at index 2.',
    five: 'proofArtifactBase64 in log-proof.json.',
    seven: 'appendedProofArtifactBase64 in same-log-append-renewal.json.',
    fork: 'forkProofArtifactBase64 in same-log-split-view.json.',
    larger: 'The accepted item of log-larger-tree.json with the ID after the colon.',
  },
  notePrefixes: {
    policy: 'previousCheckpointBase64 in log-test-policy.json.',
    artifact: 'The checkpoint inside the named proof artifact.',
    transition: 'notes in log-signature-transition.json.',
    larger: 'notes in log-larger-tree.json.',
  },
  notes: {sevenOtherTree},
  paths,
  accepted: [
    item('older-size-is-a-power-of-two', ml, 'larger:one-full-tile', 'larger:size256',
      'larger:size300', 'from256To300'),
    item('older-size-is-not-a-power-of-two', ml, partial, 'larger:size300',
      'larger:size65537', 'from300To65537'),
    item('path-inside-the-proof-damaged', ml, partial, 'larger:size300',
      'larger:size65537', 'from300To65537', {change: 'own-path-damaged'}),
    item('same-log-of-seven-entries', ml, 'seven', 'transition:sevenMlDsa87',
      'larger:size300', 'from7To300'),
    item('external-ed25519-log', ed, 'five', 'artifact:five', 'artifact:seven', 'from5To7'),
    item('ed25519-proof-to-the-transition-checkpoint', ed, 'three', 'policy:three',
      'transition:fiveBoth', 'from3To5'),
    item('ml-dsa-87-from-the-transition-checkpoint', ml, 'five', 'transition:fiveBoth',
      'larger:size300', 'from5To300'),
  ],
  rejected: [
    item('accepted-checkpoint-smaller', ml, partial, 'larger:size300', 'larger:size256',
      'from256To300', {error: sizeError}),
    item('accepted-checkpoint-of-the-same-size', ml, partial, 'larger:size300', 'larger:size300',
      'from256To300', {error: sizeError}),
    item('other-tree-of-the-same-log', ml, 'fork', 'sevenOtherTree', 'larger:size300',
      'from7To300', {error: 'Checkpoint consistency proof failed'}),
    item('path-node-changed', ml, partial, 'larger:size300', 'larger:size65537',
      'from300To65537', {change: 'path-node-changed', error: 'Checkpoint consistency proof failed'}),
    item('path-one-node-short', ml, partial, 'larger:size300', 'larger:size65537',
      'from300To65537', {change: 'path-one-node-short', error: 'Short consistency path'}),
    item('path-one-node-long', ml, partial, 'larger:size300', 'larger:size65537',
      'from300To65537', {change: 'path-one-node-long', error: 'Long consistency path'}),
    item('path-inside-the-proof-supplied', ml, partial, 'larger:size300', 'larger:size65537',
      'from256To300', {error: 'Short consistency path'}),
    item('proof-checkpoint-later-than-accepted', ml, 'five', 'transition:fiveLater',
      'transition:sevenMlDsa87', 'from5To7',
      {error: 'ML-DSA-87 checkpoint of the proof is later than the accepted checkpoint'}),
    item('proof-checkpoint-of-another-key', ml, 'five', 'transition:fiveOtherKey',
      'transition:sevenMlDsa87', 'from5To7', {error: absent}),
    item('accepted-signature-changed', ml, partial, 'larger:size300', 'larger:size65537',
      'from300To65537', {change: 'accepted-signature-changed',
        error: 'Invalid trusted checkpoint signature'}),
    item('ed25519-proof-with-ml-dsa-87-policy', ml, 'five', 'transition:fiveEd25519',
      'larger:size300', 'from5To300', {error: absent}),
    item('ml-dsa-87-accepted-with-ed25519-policy', ed, 'five', 'transition:fiveEd25519',
      'larger:size300', 'from5To300', {error: absent}),
    item('inclusion-node-changed', ml, partial, 'larger:size300', 'larger:size65537',
      'from300To65537', {change: 'inclusion-node-changed',
        error: 'Inclusion path does not reach signed checkpoint root'}),
    item('another-jws', ml, partial, 'larger:size300', 'larger:size65537', 'from300To65537',
      {change: 'another-jws', error: 'Logged entry differs from the complete JWS digest entry'}),
  ],
};
writeFileSync(process.argv[2] ?? new URL('../vectors/log-older-proof.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n');
