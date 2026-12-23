// Builds vectors/log-signature-transition.json: checkpoints of the external log in
// log-proof.json while it changes from Ed25519 to ML-DSA-87. The Ed25519 lines are
// copied from merged vectors, and no Ed25519 signature is made here. Both ML-DSA-87
// keys come from published seed labels, so their private keys are public and the
// signatures are test fixtures only. ML-DSA-87 signing is hedged, so a rebuild yields
// new, equally valid signatures. An optional argument names another output file.
import {createHash, createPrivateKey, createPublicKey, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {mlDsa87SignedNoteKeyId, restoreSyntheticLogProofArtifact}
  from '../reference/log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const policy = load('log-test-policy.json');
const origin = policy.origin;
const seedLabel = 'CertConcord ML-DSA-87 synthetic log transition v1';
const otherSeedLabel = 'CertConcord ML-DSA-87 synthetic log transition other key v1';
const transitionTimestamp = 1798000000;
const nextTimestamp = 1798003600;
const at = 1798007200;

function keyFrom(label) {
  const key = createPrivateKey({key: Buffer.concat([
    Buffer.from('3034020100300b060960864801650304031304228020', 'hex'),
    createHash('sha256').update(label, 'utf8').digest()]), format: 'der', type: 'pkcs8'});
  const raw = createPublicKey(key).export({type: 'spki', format: 'der'}).subarray(-2592);
  return {key, raw, keyId: mlDsa87SignedNoteKeyId(origin, raw)};
}
const log = keyFrom(seedLabel);
const other = keyFrom(otherSeedLabel);

const u64 = value => {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes;
};
const opaque = value => Buffer.concat([Buffer.from([Buffer.byteLength(value)]), Buffer.from(value)]);

function split(note) {
  const text = Buffer.from(note).toString('utf8');
  const end = text.lastIndexOf('\n\n') + 1;
  const [, size, rootBase64] = text.split('\n');
  return {body: text.slice(0, end), ed25519Line: text.slice(end + 1), size, rootBase64};
}
const five = split(Buffer.from(load('log-proof.json').proof.checkpointNoteBase64, 'base64'));
const seven = split(restoreSyntheticLogProofArtifact(Buffer.from(
  load('same-log-append-renewal.json').appendedProofArtifactBase64, 'base64')).checkpointNoteBytes);

function mlDsa87Line(tree, timestamp, signer = log, rootBase64 = tree.rootBase64) {
  const message = Buffer.concat([Buffer.from('subtree/v1\n\0', 'ascii'), opaque(origin),
    u64(timestamp), opaque(origin), u64(0), u64(tree.size), Buffer.from(rootBase64, 'base64')]);
  return `\u2014 ${origin} ${Buffer.concat([signer.keyId, u64(timestamp),
    sign(null, message, signer.key)]).toString('base64')}\n`;
}
const note = (tree, ...lines) => Buffer.from(`${tree.body}\n${lines.join('')}`, 'utf8').toString('base64');
const transitionLine = mlDsa87Line(five, transitionTimestamp);
const nextLine = mlDsa87Line(seven, nextTimestamp);

const notes = {
  fiveBoth: note(five, five.ed25519Line, transitionLine),
  fiveBothReordered: note(five, transitionLine, five.ed25519Line),
  fiveEd25519: note(five, five.ed25519Line),
  fiveOtherKey: note(five, five.ed25519Line, mlDsa87Line(five, transitionTimestamp, other)),
  fiveOtherRoot: note(five, five.ed25519Line,
    mlDsa87Line(five, transitionTimestamp, log, seven.rootBase64)),
  fiveLater: note(five, five.ed25519Line, mlDsa87Line(five, nextTimestamp + 1)),
  sevenMlDsa87: note(seven, nextLine),
  sevenBoth: note(seven, seven.ed25519Line, nextLine),
};
const accept = {result: 'accept'};
const reject = error => ({result: 'reject', error});
const none = reject('No trusted checkpoint signature');
const path = reject('Checkpoint consistency proof failed');
const item = (id, fiveNote, sevenNote, ed25519To7, mlDsa87To7, extra) => ({id, five: fiveNote,
  seven: sevenNote, ...extra, ed25519From3To5: accept, ed25519From5To7: ed25519To7,
  mlDsa87From5To7: mlDsa87To7});

const vector = {
  scope: 'Synthetic checkpoints of one external log that changes from Ed25519 to ML-DSA-87 over the trees of log-proof.json and same-log-append-renewal.json. The Ed25519 lines are copied from those vectors. The ML-DSA-87 keys derive from the published seed labels below, so their private keys are public and the signatures are test fixtures without signer authenticity. Every timestamp is synthetic.',
  mlDsa87SeedLabel: seedLabel,
  otherMlDsa87SeedLabel: otherSeedLabel,
  privateKeysPublic: true,
  mlDsa87Policy: {signatureScheme: 'ml-dsa-87', origin, keyName: origin,
    keyIdHex: log.keyId.toString('hex'), publicKeyRawHex: log.raw.toString('hex'), at},
  otherMlDsa87KeyIdHex: other.keyId.toString('hex'),
  transitionTimestamp: String(transitionTimestamp),
  nextTimestamp: String(nextTimestamp),
  notes,
  cases: [
    item('both-signatures-at-size-5', 'fiveBoth', 'sevenMlDsa87', none, accept),
    item('signature-lines-reordered', 'fiveBothReordered', 'sevenMlDsa87', none, accept),
    item('both-signatures-at-both-sizes', 'fiveBoth', 'sevenBoth', accept, accept),
    item('no-common-checkpoint', 'fiveEd25519', 'sevenMlDsa87', none, none),
    item('another-ml-dsa-87-key', 'fiveOtherKey', 'sevenMlDsa87', none, none),
    item('signature-over-another-root', 'fiveOtherRoot', 'sevenMlDsa87', none,
      reject('Invalid trusted checkpoint signature')),
    item('size-5-signed-after-size-7', 'fiveLater', 'sevenMlDsa87', none,
      reject('Previous ML-DSA-87 checkpoint is later than the current checkpoint')),
    item('changed-consistency-path', 'fiveBoth', 'sevenBoth', path, path,
      {changedConsistencyPath: true}),
  ],
};
writeFileSync(process.argv[2] ?? new URL('../vectors/log-signature-transition.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n');
