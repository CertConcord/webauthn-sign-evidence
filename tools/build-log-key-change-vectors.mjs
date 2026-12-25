// Builds vectors/log-key-change.json: checkpoints of one log that changes from one
// ML-DSA-87 key to another over the trees of log-proof.json and
// same-log-append-renewal.json. All three keys come from published seed labels, so their
// private keys are public and the signatures are test fixtures only. ML-DSA-87 signing is
// hedged, so a rebuild yields new, equally valid signatures. An optional argument names
// another output file.
import {createHash, createPrivateKey, createPublicKey, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {mlDsa87SignedNoteKeyId, restoreSyntheticLogProofArtifact}
  from '../reference/log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const testPolicy = load('log-test-policy.json');
const origin = testPolicy.origin;
const start = 1798000000;
const at = start + 1000;
const seedLabels = {
  old: 'CertConcord ML-DSA-87 synthetic log transition v1',
  new: 'CertConcord ML-DSA-87 synthetic log key change new key v1',
  other: 'CertConcord ML-DSA-87 synthetic log transition other key v1',
};
const keys = Object.fromEntries(Object.entries(seedLabels).map(([name, label]) => {
  const key = createPrivateKey({key: Buffer.concat([
    Buffer.from('3034020100300b060960864801650304031304228020', 'hex'),
    createHash('sha256').update(label, 'utf8').digest()]), format: 'der', type: 'pkcs8'});
  const raw = createPublicKey(key).export({type: 'spki', format: 'der'}).subarray(-2592);
  return [name, {key, raw, keyId: mlDsa87SignedNoteKeyId(origin, raw)}];
}));

const textOf = note => {
  const text = Buffer.from(note).toString('utf8');
  return text.slice(0, text.lastIndexOf('\n\n') + 1);
};
const texts = {
  three: textOf(Buffer.from(testPolicy.previousCheckpointBase64, 'base64')),
  five: textOf(Buffer.from(load('log-proof.json').proof.checkpointNoteBase64, 'base64')),
  seven: textOf(restoreSyntheticLogProofArtifact(Buffer.from(
    load('same-log-append-renewal.json').appendedProofArtifactBase64, 'base64')).checkpointNoteBytes),
};

const u64 = value => {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes;
};
const opaque = value => Buffer.concat([Buffer.from([Buffer.byteLength(value)]), Buffer.from(value)]);
const lines = new Map();
function line(tree, signer, seconds) {
  const id = [tree, signer, seconds].join();
  if (!lines.has(id)) {
    const [, size, root] = texts[tree].split('\n');
    const message = Buffer.concat([Buffer.from('subtree/v1\n\0', 'ascii'), opaque(origin),
      u64(start + seconds), opaque(origin), u64(0), u64(size), Buffer.from(root, 'base64')]);
    lines.set(id, `\u2014 ${origin} ${Buffer.concat([keys[signer].keyId, u64(start + seconds),
      sign(null, message, keys[signer].key)]).toString('base64')}\n`);
  }
  return lines.get(id);
}
// The name of a note gives its tree and the key and time of each signature line.
const notes = {};
function note(tree, ...signatures) {
  const name = [tree, ...signatures.map(([signer, seconds]) => `${signer}-${seconds}`)].join(' ');
  notes[name] = Buffer.from(`${texts[tree]}\n${signatures.map(([signer, seconds]) =>
    line(tree, signer, seconds)).join('')}`, 'utf8').toString('base64');
  return name;
}

const accept = {result: 'accept'};
const reject = error => ({result: 'reject', error});
const none = reject('No trusted checkpoint signature');
const apart = reject('The two steps of a log key change do not share one checkpoint');
const order = reject('Old log key signed a smaller tree later than the new log key signed a larger tree');
const item = (id, oldKey, newKey, expected = accept, steps = [accept, accept], call = 'tiled') =>
  ({id, call, oldKey: {from: oldKey[0], to: oldKey[1]}, newKey: {from: newKey[0], to: newKey[1]},
    expected: {oldKey: steps[0], newKey: steps[1], change: expected}});
const three = seconds => note('three', ['old', seconds]);
const five = (oldTime, newTime) => note('five', ['old', oldTime], ['new', newTime]);
const seven = seconds => note('seven', ['new', seconds]);
// Both steps use the same note at the change.
const change = (id, first, joint, last, ...rest) => item(id, [first, joint], [joint, last], ...rest);

const cases = [
  change('ordinary-change', three(100), five(200, 210), seven(300)),
  change('new-key-signs-size-5-first', three(100), five(250, 230), seven(300)),
  change('equal-times', three(200), five(200, 200), seven(200)),
  change('no-common-checkpoint', three(100), note('five', ['old', 200]), seven(300),
    none, [accept, none]),
  change('size-5-without-the-old-key', three(100), note('five', ['new', 210]), seven(300),
    none, [none, accept]),
  change('line-of-another-new-key', three(100), note('five', ['old', 200], ['other', 210]),
    seven(300), none, [accept, none]),
  item('two-checkpoints-of-size-5', [three(100), five(200, 210)], [five(200, 220), seven(300)], apart),
  change('old-size-3-after-new-size-5', three(200), five(250, 150), seven(300), order),
  change('old-size-5-after-new-size-7', three(100), five(250, 230), seven(240), order),
  change('old-step-of-equal-size', note('five', ['old', 260]), five(250, 230), seven(300)),
  change('old-step-of-equal-size-after-new-size-7', note('five', ['old', 400]), five(250, 230),
    seven(300), order),
  change('new-step-of-equal-size', three(100), five(250, 210), note('five', ['new', 150])),
  change('new-step-of-equal-size-before-old-size-3', three(200), five(250, 210),
    note('five', ['new', 150]), order),
  change('both-steps-of-equal-size', note('five', ['old', 400]), five(250, 210),
    note('five', ['new', 150])),
  change('stored-proofs', three(100), five(200, 210), seven(300), accept, [accept, accept], 'older'),
  change('stored-proofs-old-size-3-after-new-size-5', three(200), five(250, 150), seven(300),
    order, [accept, accept], 'older'),
  change('stored-proofs-old-size-5-after-new-size-7', three(100), five(250, 230), seven(240),
    order, [accept, accept], 'older'),
];
const policy = name => ({signatureScheme: 'ml-dsa-87', origin, keyName: origin,
  keyIdHex: keys[name].keyId.toString('hex'), publicKeyRawHex: keys[name].raw.toString('hex'), at});
const vector = {
  scope: 'Synthetic checkpoints of one log that changes from one ML-DSA-87 key to another over the trees of log-proof.json and same-log-append-renewal.json. The keys derive from the published seed labels below, so their private keys are public and the signatures are test fixtures without signer authenticity. Every timestamp is synthetic.',
  seedLabels,
  privateKeysPublic: true,
  noteNames: `A note name gives the tree, then the key and time of each signature line. Times are seconds after ${start}.`,
  oldKeyPolicy: policy('old'),
  newKeyPolicy: policy('new'),
  notes,
  cases,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/log-key-change.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n');
