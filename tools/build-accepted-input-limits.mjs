// Builds vectors/accepted-input-limits.json: valid inputs that a stricter check would refuse,
// and wrong inputs that a missing condition would accept. New ML-DSA-87 checkpoint signatures
// use the published seed label of log-ml-dsa-87-checkpoint.json, so the private key is public.
// The Ed25519 signatures are those of log-proof.json and log-test-policy.json. The keys of the
// timestamp tokens exist only in memory. ML-DSA-87 signing is hedged, so a rebuild yields new,
// equally valid signatures and tokens. An optional argument names another output file.
import {createHash, createPrivateKey, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {mlDsa87SignedNoteKeyId, syntheticJwsLogEntry} from '../reference/log-proof.mjs';
import {digest, issue, root as tokenRoot} from './synthetic-timestamp.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const checkpoint = load('log-ml-dsa-87-checkpoint.json');
const stored = load('log-proof.json');
const edPolicy = load('log-test-policy.json');
const base64 = value => Buffer.from(value, 'base64');
const hex = value => Buffer.from(value.replaceAll(' ', ''), 'hex');
const hash = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest();
const accepted = (id, input) => ({id, result: 'accepted', ...input});
const refused = (id, rule, input) => ({id, result: 'refused', rule, ...input});

const key = createPrivateKey({key: Buffer.concat([
  hex('3034020100300b060960864801650304031304228020'),
  createHash('sha256').update(checkpoint.mlDsa87SeedLabel, 'utf8').digest()]),
format: 'der', type: 'pkcs8'});
const u64 = value => {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes;
};
const keyId = name => mlDsa87SignedNoteKeyId(name, hex(checkpoint.publicKeyRawHex));
function signedNote(name, size, root, timestamp) {
  const encoded = Buffer.from(name, 'utf8');
  const opaque = Buffer.concat([Buffer.from([encoded.length]), encoded]);
  const message = Buffer.concat([Buffer.from('subtree/v1\n\0', 'ascii'), opaque,
    u64(timestamp), opaque, u64(0), u64(size), root]);
  return `${name}\n${size}\n${root.toString('base64')}\n\n— ${name} ${Buffer.concat([
    keyId(name), u64(timestamp), sign(null, message, key)]).toString('base64')}\n`;
}

// Merkle tree of RFC 6962, section 2.1.
const below = size => 2 ** Math.ceil(Math.log2(size) - 1);
const node = (left, right) => hash(Buffer.from([1]), left, right);
function treeRoot(leaves) {
  if (leaves.length === 1) return leaves[0];
  const split = below(leaves.length);
  return node(treeRoot(leaves.slice(0, split)), treeRoot(leaves.slice(split)));
}
function inclusion(index, leaves) {
  if (leaves.length === 1) return [];
  const split = below(leaves.length);
  const [left, right] = [leaves.slice(0, split), leaves.slice(split)];
  return index < split ? [...inclusion(index, left), treeRoot(right)] :
    [...inclusion(index - split, right), treeRoot(left)];
}
const {origin} = checkpoint;
const [at, now, before] = [checkpoint.at, checkpoint.currentTimestamp, checkpoint.previousTimestamp];
const text = value => Buffer.from(value, 'ascii');
const jwsEntry = syntheticJwsLogEntry(text(load('optional-jws.json').compactAscii));
function proofFields(entries, index, inclusionPath, consistencyPath) {
  const length = entry => Buffer.from([entry.length >> 8, entry.length & 0xff]);
  const hexes = path => path.map(item => item.toString('hex'));
  return {entryIndex: index, inclusionPathHex: hexes(inclusionPath),
    consistencyPathHex: hexes(consistencyPath),
    entryBundleBase64: Buffer.concat(entries.flatMap(entry => [length(entry), entry])).toString('base64'),
    levelZeroTileBase64: Buffer.concat(entries.map(leafOf)).toString('base64')};
}
const leafOf = entry => hash(Buffer.from([0]), entry);

// Two states of one log: one entry, and eight entries with an empty one at the end.
const eight = [jwsEntry, ...Array.from({length: 6}, (_, i) => text(`entry ${i + 1}`)), Buffer.alloc(0)];
const leaves = eight.map(leafOf);
// The consistency path from the first leaf is its inclusion path.
const oneToEight = inclusion(0, leaves);
// The largest tree: the last tile has 255 entries, and one synthetic node stands for each
// subtree of 2^8 to 2^52 entries on its left. Such a log does not exist.
const largest = Number.MAX_SAFE_INTEGER;
const lastTile = Array.from({length: 255}, (_, i) => i === 2 ? jwsEntry : text(`entry ${i}`));
const lastLeaves = lastTile.map(leafOf);
const siblings = Array.from({length: 45}, (_, i) =>
  hash(text(`synthetic subtree of 2^${i + 8} entries`)));
const largestNote = signedNote(origin, largest, siblings.reduce((right, left) => node(left, right),
  treeRoot(lastLeaves)), now);

const byteOrderMark = '\ufeff';
const markedOrigin = byteOrderMark + origin;
const current = base64(checkpoint.currentCheckpointBase64).toString('utf8');
const roots = [checkpoint.currentCheckpointBase64, checkpoint.previousCheckpointBase64]
  .map(value => base64(base64(value).toString('utf8').split('\n')[2]));
const named = (name, [later, earlier] = [now, before]) => ({
  note: signedNote(name, 5, roots[0], later), previousNote: signedNote(name, 3, roots[1], earlier),
  policy: {origin: name, keyName: name, keyIdHex: keyId(name).toString('hex')}});
const other = name => `— ${name} AAAAAA==\n`;
// The key ID is outside the Ed25519 signature, so the stored signatures stay valid.
const edNotes = [stored.proof.checkpointNoteBase64, edPolicy.previousCheckpointBase64]
  .map(value => base64(value).toString('utf8'));
function withKeyId(note, id) {
  const start = note.lastIndexOf(' ') + 1;
  return note.slice(0, start) +
    Buffer.concat([hex(id), base64(note.slice(start, -1)).subarray(4)]).toString('base64') + '\n';
}
const edCase = id => accepted(`ed25519-key-id-${id}`, {log: 'ed25519-external',
  note: withKeyId(edNotes[0], id), previousNote: withKeyId(edNotes[1], id), policy: {keyIdHex: id}});
// A line of an unknown key whose name fills the note to the given number of bytes.
const filled = bytes => ({note: current, fillNoteToBytes: bytes});
const asciiName = Array.from({length: 94}, (_, i) => String.fromCharCode(0x21 + i)).join('')
  .replace('+', '');
const checkpoints = [
  accepted('tree-of-one-entry', {note: signedNote(origin, 1, leaves[0], now),
    previousNote: signedNote(origin, 1, leaves[0], before), proof: proofFields([jwsEntry], 0, [], []),
    expected: {previousSize: 1, currentSize: 1, index: 0}}),
  accepted('tree-of-eight-entries-after-one', {note: signedNote(origin, 8, treeRoot(leaves), now),
    previousNote: signedNote(origin, 1, leaves[0], before),
    proof: proofFields(eight, 0, inclusion(0, leaves), oneToEight),
    expected: {previousSize: 1, currentSize: 8, index: 0}}),
  accepted('tree-of-2-to-the-53-minus-1-entries', {note: largestNote, previousNote: largestNote,
    proof: proofFields(lastTile, largest - 253, [...inclusion(2, lastLeaves), ...siblings], []),
    expected: {previousSize: largest, currentSize: largest, index: largest - 253}}),
  accepted('origin-of-one-byte', named('a')),
  {...accepted('origin-starts-with-u-feff', named(markedOrigin)), ninthSnapshot: 'refused'},
  refused('u-feff-before-the-origin', 'origin', {note: byteOrderMark + current}),
  refused('origin-without-its-u-feff', 'origin', {...named(markedOrigin), note: current}),
  accepted('verification-time-zero', {...named(origin, [30, 29]), policy: {at: 0}}),
  refused('verification-time-zero-and-31-seconds', 'timestamp-future',
    {...named(origin, [31, 30]), policy: {at: 0}}),
  accepted('printable-ascii-in-an-unknown-key-name', {note: current + other(asciiName)}),
  accepted('other-characters-in-an-unknown-key-name', {ninthSnapshot: 'refused',
    note: current + other('a\u007f\u00e9\u200b\u2060\ufeff\u{1f511}b')}),
  accepted('another-name-with-the-trusted-key-id',
    {note: `${current}— other ${keyId(origin).toString('base64')}\n`}),
  accepted('ed25519-another-name-with-the-trusted-key-id', {log: 'ed25519-external',
    note: `${edNotes[0]}— other ${hex(edPolicy.keyIdHex).toString('base64')}\n`}),
  edCase('01234567'), edCase('89abcdef'),
  accepted('note-of-131072-bytes', filled(131072)),
  refused('note-of-131073-bytes', 'note-bytes', filled(131073)),
];

const proofArtifacts = [
  accepted('entry-index-zero', {change: {entryIndex: 0}}),
  accepted('entry-bundle-of-two-bytes', {change: {entryBundleBase64: 'AAA='}}),
  accepted('artifact-of-131072-bytes', {change: {}, fillArtifactToBytes: 131072}),
  refused('artifact-of-131073-bytes', 'artifact-bytes', {change: {}, fillArtifactToBytes: 131073}),
];

// The JWS field of these records is the one byte ff, base64 "/w==".
const outer = JSON.stringify({format: 'synthetic-outer-evidence-byte-record-v1',
  compactJwsBase64: '/w==', timestampRequestDerBase64: 'Qg==', timestampResponseDerBase64: null,
  unverifiedLogArtifactBase64: null});
const outerRecords = [['escaped-solidus', outer.replace('/', '\\/')],
  ['escape-with-uppercase-hex', outer.replace('/', '\\u002F')],
  ['escape-with-lowercase-hex', outer.replace('/', '\\u002f')],
  ['tabs', outer.replaceAll(':', ':\t')], ['carriage-returns', outer.replaceAll(',', ',\r\n')]]
  .map(([id, value]) => accepted(id, {text: value, expected: {compactJwsHex: 'ff'}}));

const bytes = (id, rule, call, value, more = {}) => ({...(rule === null ? accepted(id, {call}) :
  refused(id, rule, {call})), hex: hex(value).toString('hex'), ...more});
const ones = count => '01'.repeat(count);
const support = (id, value, expected) =>
  bytes(id, null, 'response', `a2 06 41 01 08 ${value}`, {expected});
const cbor = [
  bytes('key-handle-of-23-bytes', null, 'request', `a2 02 57 ${ones(23)} 06 41 02`,
    {expected: ones(23)}),
  bytes('key-handle-of-24-bytes', null, 'request', `a2 02 58 18 ${ones(24)} 06 41 02`,
    {expected: ones(24)}),
  bytes('content-of-65535-bytes', null, 'request', 'a2 02 41 01 06 59 ff ff',
    {thenBytes01: 65535, expected: '01'}),
  bytes('content-of-65536-bytes', 'byte-string-type', 'request', 'a2 02 41 01 06 5a 00 01 00 00',
    {thenBytes01: 65536}),
  bytes('integer-in-place-of-the-content', 'byte-string-type', 'request', 'a3 02 41 01 06 38 08 f5'),
  bytes('integer-in-place-of-the-signature', 'byte-string-type', 'response', 'a2 06 39 08 81 81 26'),
  bytes('content-before-key-handle', 'map-key', 'request', 'a2 06 41 02 02 41 01'),
  support('algorithm-minus-25', '81 81 38 18', [[-25]]),
  support('algorithm-minus-257', '81 81 39 01 00', [[-257]]),
  support('algorithm-minus-65537', '81 81 3a 00 01 00 00', [[-65537]]),
  support('list-of-24-algorithms', `81 98 18 ${'26'.repeat(24)}`, [Array(24).fill(-7)]),
  support('matrix-of-supported-pairs', '84 82 26 27 f5 00 01', [[-7, -8], true, 0, 1]),
];

const parents = [-7, -8, -9];
const supportLists = [
  accepted('two-ranges', {list: [parents, true, 0, 1, 1, 2], expected: [[-8, -9], [-7, -8]]}),
  accepted('second-range-starts-at-zero', {list: [parents, true, 1, 1, 0, 2],
    expected: [[-8, -8], [-7, -9]]}),
  refused('algorithm-with-a-fraction', 'algorithm-list', {list: [[1.5]]}),
  refused('parent-length-with-a-fraction', 'child-index', {list: [parents, true, 0, -0.5, 0]}),
  refused('child-length-with-a-fraction', 'parent-index', {list: [parents, true, 0, 0, -0.5]}),
];

const algorithm = (id, rule, alg) => rule === null ? accepted(id, {alg}) : refused(id, rule, {alg});
const conditionalArgs = [
  algorithm('smallest-long', null, -(2 ** 31)), algorithm('largest-long', null, 2 ** 31 - 1),
  algorithm('one-below-the-smallest-long', 'algorithm-long', -(2 ** 31) - 1),
  algorithm('one-above-the-largest-long', 'algorithm-long', 2 ** 31),
  algorithm('algorithm-with-a-fraction', 'algorithm-long', 1.5),
];

// The gate returns a value and refuses nothing. Each false case misses one condition.
const gate = {format: 'packed', trustedPackedX5c: true, selfAttested: false};
const attestationGate = [['all-conditions', {}, true], ['another-format', {format: 'none'}, false],
  ['no-trusted-certificate', {trustedPackedX5c: false}, false],
  ['self-attested', {selfAttested: true}, false],
].map(([id, change, expected]) => accepted(id, {input: {...gate, ...change}, expected}));

const facts = ['attestationVerified', 'userPresenceVerified', 'userVerificationVerified',
  'associatedWebAuthnResultVerified'];
const verified = Object.fromEntries(facts.map(name => [name, true]));
const operations = [
  accepted('all-four-facts', {facts: verified, expected: []}),
  ...facts.map(name => accepted(`without-${name}`,
    {facts: {...verified, [name]: false}, expected: [name]})),
];

let serial = 0xc1;
const operationBytes = readFileSync(new URL('../vectors/operation-evidence.json', import.meta.url));
const token = (id, genTime, accuracyMicros, accuracyDerHex) => accepted(id, {
  token: {covered: 'operation',
    ...issue(operationBytes, genTime, (serial++).toString(16), accuracyDerHex)},
  expected: {genTime, accuracyMicros}});
const tokens = [
  ...[2, 3, 4, 6, 7, 8].map(digit =>
    token(`fraction-ends-in-${digit}`, `20261201000000.${digit}Z`, 1000000)),
  token('accuracy-of-zero-seconds', '20261201000000Z', 0, '3003020100'),
  token('accuracy-of-128-milliseconds', '20261201000000Z', 128000, '300480020080'),
  token('accuracy-of-300-milliseconds', '20261201000000Z', 300000, '30048002012c'),
];
const derLengths = [
  accepted('three-length-bytes', {hex: '0483010000', thenBytes01: 65536}),
  refused('four-length-bytes', 'der-length-form', {hex: '048401000000', thenBytes01: 2 ** 24}),
];

const component = 'this component';
const rules = {
  'algorithm-list': 'Web IDL long, signed 32-bit', 'algorithm-long': 'Web IDL long, signed 32-bit',
  'artifact-bytes': component, 'byte-string-type': `${component}; the pinned v6 CDDL has bstr`,
  'child-index': 'pinned v6 CDDL, uint', 'der-length-form': component,
  'map-key': component, 'note-bytes': component,
  origin: 'C2SP tlog-checkpoint, Note text, and the origin of the policy',
  'parent-index': 'pinned v6 CDDL, uint', 'timestamp-future': 'C2SP tlog-cosignature, Checkpoint cosignatures',
};
const vector = {
  scope: 'Synthetic valid inputs that a stricter check would refuse, and wrong inputs that a missing condition would accept. An accepted input returns a result, which can be negative; expected gives it. Each refused input names the rule that refuses it. The rule names belong to this vector; the modules define no result codes. A ninthSnapshot value is the result of the ninth public snapshot where it was different.',
  sources: checkpoint.sources,
  privateKeysPublic: true,
  mlDsa87SeedLabel: checkpoint.mlDsa87SeedLabel,
  issuedByTsa: false,
  genTimeIsSynthetic: true,
  verificationTime: at,
  rules,
  tokenTrustAnchorDerBase64: tokenRoot.certificate.toString('base64'),
  tokenCovered: {operation: {source: 'the exact bytes of operation-evidence.json',
    sha512: digest('sha512', operationBytes)}},
  checkpoints, proofArtifacts, outerRecords, cbor, supportLists, conditionalArgs, attestationGate,
  operations, tokens, derLengths,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/accepted-input-limits.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
