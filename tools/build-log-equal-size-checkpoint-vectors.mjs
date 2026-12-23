// Builds vectors/log-equal-size-checkpoint.json: the accepted checkpoint and the
// checkpoint of the proof have the same size. All notes but one come from
// vectors/log-signature-transition.json. The new one is an ML-DSA-87 checkpoint
// under the published seed label of that vector, so its private key is public and
// the signature is a test fixture only. No Ed25519 signature is made here. ML-DSA-87
// signing is hedged, so a rebuild yields a new, equally valid signature. An optional
// argument names another output file.
import {createHash, createPrivateKey, createPublicKey, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';

const transition = JSON.parse(readFileSync(
  new URL('../vectors/log-signature-transition.json', import.meta.url), 'utf8'));
const {origin, keyIdHex, publicKeyRawHex} = transition.mlDsa87Policy;
const key = createPrivateKey({key: Buffer.concat([
  Buffer.from('3034020100300b060960864801650304031304228020', 'hex'),
  createHash('sha256').update(transition.mlDsa87SeedLabel, 'utf8').digest()]),
format: 'der', type: 'pkcs8'});
if (createPublicKey(key).export({type: 'spki', format: 'der'}).subarray(-2592)
  .toString('hex') !== publicKeyRawHex) throw new Error('Transition key differs');

const otherRootLabel = 'CertConcord synthetic other root of size 5 v1';
const otherRoot = createHash('sha256').update(otherRootLabel, 'utf8').digest();
const timestamp = Number(transition.transitionTimestamp);
const u64 = value => {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes;
};
const opaque = value => Buffer.concat([Buffer.from([Buffer.byteLength(value)]), Buffer.from(value)]);
const signature = sign(null, Buffer.concat([Buffer.from('subtree/v1\n\0', 'ascii'),
  opaque(origin), u64(timestamp), opaque(origin), u64(0), u64(5), otherRoot]), key);
const signatureLine = `\u2014 ${origin} ${Buffer.concat([Buffer.from(keyIdHex, 'hex'),
  u64(timestamp), signature]).toString('base64')}\n`;
const fiveOtherTree = Buffer.from(
  `${origin}\n5\n${otherRoot.toString('base64')}\n\n${signatureLine}`, 'utf8').toString('base64');

const accept = {result: 'accept'};
const reject = error => ({result: 'reject', error});
const larger = reject('Previous checkpoint is larger than the current checkpoint');
const item = (id, scheme, accepted, proof, consistencyPath, expected) =>
  ({id, scheme, accepted, proof, consistencyPath, expected});
const vector = {
  scope: 'Synthetic log proofs whose accepted checkpoint has the same size as the checkpoint of the proof, with neighbouring cases. Notes named transition: come from log-signature-transition.json. The new note is signed with the ML-DSA-87 key of that vector, whose private key is public, so it is a test fixture without signer authenticity. Every timestamp is synthetic.',
  transitionVector: 'log-signature-transition.json',
  privateKeysPublic: true,
  otherRootLabel,
  notes: {fiveOtherTree},
  cases: [
    item('same-ed25519-checkpoint', 'ed25519-external', 'transition:fiveEd25519',
      'transition:fiveEd25519', 'empty', accept),
    item('ed25519-checkpoint-with-added-signature', 'ed25519-external', 'transition:fiveBoth',
      'transition:fiveEd25519', 'empty', accept),
    item('same-ml-dsa-87-checkpoint', 'ml-dsa-87', 'transition:fiveBoth',
      'transition:fiveBoth', 'empty', accept),
    item('proof-signed-later', 'ml-dsa-87', 'transition:fiveBoth',
      'transition:fiveLater', 'empty', accept),
    item('proof-signed-earlier', 'ml-dsa-87', 'transition:fiveLater',
      'transition:fiveBoth', 'empty', accept),
    item('same-size-other-root', 'ml-dsa-87', 'fiveOtherTree', 'transition:fiveBoth', 'empty',
      reject('Checkpoint consistency proof failed')),
    item('stored-path-from-size-3', 'ed25519-external', 'transition:fiveEd25519',
      'transition:fiveEd25519', 'three-to-five', reject('Long consistency path')),
    item('accepted-ed25519-size-7', 'ed25519-external', 'transition:sevenBoth',
      'transition:fiveEd25519', 'empty', larger),
    item('accepted-ml-dsa-87-size-7', 'ml-dsa-87', 'transition:sevenMlDsa87',
      'transition:fiveBoth', 'empty', larger),
    item('smaller-tree-signed-later', 'ml-dsa-87', 'transition:fiveLater',
      'transition:sevenMlDsa87', 'five-to-seven',
      reject('Previous ML-DSA-87 checkpoint is later than the current checkpoint')),
  ],
};
writeFileSync(process.argv[2] ?? new URL('../vectors/log-equal-size-checkpoint.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n');
