// Builds vectors/caller-rule-order.json: cases in which two rules of an example caller fail and
// every rule between them holds, so that each case shows which of the two comes first. Most of
// them use the tokens, records and checkpoints of earlier vectors. The keys of the new ML-DSA-87
// tokens exist only in memory, and the one new checkpoint is signed with the log key of
// log-time-coverage.json, which derives from a published seed label. A rebuild therefore yields a
// new test root and new, equally valid signatures. An optional argument names another output file.
import {createHash, createPrivateKey, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {syntheticRecordLogEntry} from '../reference/log-proof.mjs';
import {issue, newRoot, newSigner, utcTime} from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const load = name => JSON.parse(read(name));
const base64 = value => Buffer.from(value, 'base64');
const sha256 = (...parts) => createHash('sha256').update(Buffer.concat(parts)).digest();
const node = (left, right) => sha256(Buffer.from([1]), left, right);
const renewal = load('first-token-renewal.json'), rsaValidity = load('rsa-timestamp-certificate-validity.json');
const log = load('log-time-coverage.json'), older = load('log-record-older.json');
const external = load('log-proof.json');
const chains = load('timestamp-token-chain.json'), jws = load('optional-jws.json');

// Each signer has the same root. The certificate of lateSigner starts on 2027-02-01, and that of
// decemberSigner at noon on 2026-11-30.
const validity = [utcTime('261101000000Z'), utcTime('271201000000Z')];
const authority = newRoot({validity});
const signerFrom = (serial, from) => newSigner({issuer: authority, serial, ownKey: true,
  validity: [utcTime(from), validity[1]]});
const signers = {usual: signerFrom('20', '261101000000Z'), late: signerFrom('21', '270201000000Z'),
  noon: signerFrom('22', '261130120000Z')};

// The records
const LATE_ROOT = 'starts-one-second-after-gen-time';
const {snapshotAndRoot, snapshotRootAndJwsKey, otherSnapshot, otherRoot} = Object.fromEntries(
  Object.entries(renewal.covered).map(([name, {bytesBase64}]) => [name, base64(bytesBase64)]));
const withRoot = (record, root) => ({...JSON.parse(record), timestampRootCertificateDerBase64: root});
const lateRoot = rsaValidity.rsaRootsDerBase64[LATE_ROOT];
const records = Object.fromEntries(Object.entries({
  snapshotAndLateRoot: withRoot(snapshotAndRoot, lateRoot),
  otherSnapshotAndLateRoot: withRoot(otherSnapshot, lateRoot),
  otherSnapshotAndJwsKey: {...JSON.parse(otherSnapshot),
    jwsPublicKeySpkiDerBase64: JSON.parse(snapshotRootAndJwsKey).jwsPublicKeySpkiDerBase64},
  otherKeyAndCheckpoint: {format: 'synthetic-log-checkpoint-record-v1',
    publicKeyRawHex: external.selfSuppliedPublicKeyRawHex,
    checkpointNotesBase64: [external.differentSignedCurrentCheckpointBase64]},
  firstCheckpointOldKey: {format: 'synthetic-log-time-record-v1', publicKeyRawHex: older.keys.old.publicKeyRawHex,
    checkpointNotesBase64: [older.notes['3, old 11-30T00:00:00']]},
  secondCheckpointOldKey: {format: 'synthetic-log-time-record-v1', publicKeyRawHex: older.keys.old.publicKeyRawHex,
    checkpointNotesBase64: [older.notes['5, old 12-01T00:00:00, new 12-03T00:00:00']]},
  // A renewal of the token at the deadline of the token chain vector
  atTheDeadline: {format: 'synthetic-token-renewal-record-v1',
    tokenDerBase64: chains.tokens.atTheDeadline.tokenDerBase64,
    rootCertificateDerBase64: chains.rootsDerBase64.first},
}).map(([name, value]) => [name, Buffer.from(JSON.stringify(value), 'utf8')]));
const covered = {...records, snapshotAndRoot, snapshotRootAndJwsKey, otherSnapshot, otherRoot,
  signatureOnly: base64(load('log-checkpoint-coverage.json').covered.signatureOnly.bytesBase64)};

const JANUARY = '20270110000000Z', APRIL = '20270401000000Z', NOON = '20261130120000Z';
const tokens = {};
let serial = 0x800;
const token = (name, record, genTime, by = 'usual') => {
  tokens[name] = {record, ...issue(covered[record], genTime, (serial++).toString(16).padStart(4, '0'),
    undefined, {signer: signers[by]})};
};
for (const name of ['snapshotAndRoot', 'otherSnapshot', 'otherRoot', 'otherSnapshotAndLateRoot',
  'otherKeyAndCheckpoint', 'signatureOnly', 'firstCheckpointOldKey', 'secondCheckpointOldKey'])
  token(name, name, JANUARY);
token('beforeTheRsaToken', 'snapshotAndRoot', '20261127013338Z');
for (const name of ['otherSnapshot', 'otherRoot']) {
  token(`${name}, too late`, name, APRIL);
  token(`${name}, outside its certificates`, name, JANUARY, 'late');
}
token('snapshotAndLateRoot, outside its certificates', 'snapshotAndLateRoot', JANUARY, 'late');
token('atTheStart', 'snapshotRootAndJwsKey', NOON, 'noon');
token('beforeTheStart', 'snapshotRootAndJwsKey', '20261130115959.999999Z', 'noon');
token('otherSnapshotAndJwsKey', 'otherSnapshotAndJwsKey', NOON, 'noon');

// The proof of size five of the log time vector, whose last entry fixes a record with another key
const operation = read('operation-evidence.json');
const changed = JSON.parse(operation);
changed.keyGeneration.cosePublicKeyHex = changed.keyGeneration.cosePublicKeyHex.slice(0, -64) +
  jws.publicKeySpkiDerHex.slice(-64);
const anotherKey = Buffer.from(JSON.stringify(changed), 'utf8');
const signed = JSON.parse(operation), tbs = Buffer.from(signed.signingOperation.tbsHex, 'hex');
tbs[tbs.length - 1] ^= 1;
signed.signingOperation.tbsHex = tbs.toString('hex');
const anotherContent = Buffer.from(JSON.stringify(signed), 'utf8');
function proofOver(covered, record) {
  const {ordinary} = log.proofs;
  const entry = syntheticRecordLogEntry(record), leaf = sha256(Buffer.from([0]), entry);
  const [bundle, tile] = [ordinary.entryBundleBase64, ordinary.levelZeroTileBase64].map(base64);
  const root = node(Buffer.from(ordinary.inclusionPathHex[0], 'hex'), leaf);
  const u64 = value => {
    const bytes = Buffer.alloc(8);
    bytes.writeBigUInt64BE(BigInt(value));
    return bytes;
  };
  const at = u64(Date.parse(ordinary.time) / 1000);
  const opaque = Buffer.concat([Buffer.from([log.origin.length]), Buffer.from(log.origin, 'ascii')]);
  const key = createPrivateKey({key: Buffer.concat([
    Buffer.from('3034020100300b060960864801650304031304228020', 'hex'),
    sha256(Buffer.from(log.seedLabels.log, 'utf8'))]), format: 'der', type: 'pkcs8'});
  const line = Buffer.concat([Buffer.from(log.keys.log.keyIdHex, 'hex'), at, sign(null,
    Buffer.concat([Buffer.from('subtree/v1\n\0', 'ascii'), opaque, at, opaque, u64(0), u64(5), root]), key)]);
  return {...ordinary, covered,
    checkpointNoteBase64: Buffer.from(`${log.origin}\n5\n${root.toString('base64')}\n\n\u2014 ${log.origin} ` +
      `${line.toString('base64')}\n`, 'utf8').toString('base64'),
    entryBundleBase64: Buffer.concat([bundle.subarray(0, -entry.length), entry]).toString('base64'),
    levelZeroTileBase64: Buffer.concat([tile.subarray(0, -32), leaf]).toString('base64'),
    consistencyPathHex: [...ordinary.consistencyPathHex.slice(0, -1), leaf.toString('hex')]};
}

// The cases
const BEFORE = '2026-11-27T01:33:39Z', DECEMBER = '2026-12-01T00:00:00Z', JUNE = '2027-06-01T00:00:00Z';
const OUTSIDE = 'first-token-outside-its-certificates', AFTER = 'token-after-revocation';
const [SNAPSHOT, ROOT] = ['snapshot-not-covered', 'root-not-covered'];
const FIRST = 'before-the-first-token';
const under = (name, trusted = ['root']) => ({evidence: {record: tokens[name].record, chain: [{token: name}],
  root: 'root', trusted}});
const revoked = {revocations: [{certificate: 'rsa', revokedAt: '2026-11-27T01:33:20Z', reason: 4}]};
const badForm = {revocations: [{}]};
const rsa = (id, expected, validationTime, more, rsaRoot = 'stored') => ({id, rsaRoot, validationTime, ...more, expected});
const firstToken = [
  rsa('form-and-before-the-token', 'revocation-form', BEFORE, badForm),
  rsa('form-and-outside', 'revocation-form', DECEMBER, badForm, LATE_ROOT),
  rsa('before-the-token-and-revoked', FIRST, BEFORE, revoked),
  rsa('before-the-token-and-another-snapshot', FIRST, BEFORE, under('otherSnapshot')),
  rsa('before-the-token-and-another-root', FIRST, BEFORE, under('otherRoot')),
  rsa('before-the-token-and-chain', FIRST, BEFORE, under('snapshotAndRoot')),
  rsa('outside-and-another-snapshot', OUTSIDE, JUNE, under('otherSnapshotAndLateRoot'), LATE_ROOT),
  rsa('revoked-and-another-snapshot', AFTER, JUNE, {...under('otherSnapshot'), ...revoked}),
  rsa('revoked-and-another-root', AFTER, JUNE, {...under('otherRoot'), ...revoked}),
  rsa('revoked-and-chain', AFTER, JUNE, {...under('snapshotAndRoot', []), ...revoked}),
  rsa('another-snapshot-and-chain', SNAPSHOT, JUNE, under('otherSnapshot', [])),
  rsa('another-root-and-chain', ROOT, JUNE, under('otherRoot', [])),
  rsa('chain-and-earlier-than-the-token', 'certificates-ended', '2028-01-01T00:00:00Z', under('beforeTheRsaToken')),
];

const LATE = 'renewal-too-late', OWN = 'renewal-outside-its-certificates';
const renewed = (id, expected, name, rsaRoot = 'stored') =>
  ({id, rsaRoot, renewal: {record: tokens[name].record, token: name}, expected});
const olderCaller = [
  renewed('outside-and-renewal-outside', OUTSIDE, 'snapshotAndLateRoot, outside its certificates', LATE_ROOT),
  renewed('outside-and-another-snapshot', OUTSIDE, 'otherSnapshotAndLateRoot', LATE_ROOT),
  renewed('outside-and-another-root', OUTSIDE, 'snapshotAndRoot', LATE_ROOT),
  renewed('too-late-and-another-snapshot', LATE, 'otherSnapshot, too late'),
  renewed('too-late-and-another-root', LATE, 'otherRoot, too late'),
  renewed('renewal-outside-and-another-snapshot', OWN, 'otherSnapshot, outside its certificates'),
  renewed('renewal-outside-and-another-root', OWN, 'otherRoot, outside its certificates'),
];
const jwsCase = (id, name, expected) => ({id, renewal: {record: tokens[name].record, token: name}, expected});
const jwsSignature = [
  jwsCase('at-the-start-of-the-certificates', 'atTheStart', 'counts'),
  jwsCase('one-microsecond-before-the-certificates', 'beforeTheStart', 'does-not-count'),
  jwsCase('another-snapshot', 'otherSnapshotAndJwsKey', 'does-not-count'),
];

// The conditions on the time of a log checkpoint: how a case fails each one
const usual = {key: 'log', accuracyMicros: 1000000, operatorIndependent: true};
const early = '2026-11-30T00:00:00Z'; // more than 30 seconds before the checkpoint
const conditions = {
  'another-source': ['not-a-time-source', {source: {key: 'other'}}],
  operator: ['operator-not-independent', {source: {operatorIndependent: false}}],
  ed25519: ['not-ml-dsa-87', {proof: 'log-proof.json'}],
  'no-accuracy': ['accuracy-not-configured', {source: {accuracyMicros: undefined}}],
  'low-accuracy': ['accuracy-below-one-second', {source: {accuracyMicros: 999999}}],
  proof: ['proof-refused', {verificationTime: early}],
  content: ['content-not-covered', {proof: 'withoutKey'}],
  deadline: ['not-before-the-deadline', {proof: 'onlyInTheLargerTree'}],
};
function both(first, second) {
  const [one, other] = [conditions[first][1], conditions[second][1]];
  const ed25519 = [first, second].includes('ed25519');
  const verificationTime = one.verificationTime ?? other.verificationTime;
  const source = {...usual, ...(ed25519 && {key: 'log-test-policy.json'}), ...one.source, ...other.source};
  // The clocks of the two logs differ, so the Ed25519 proof fails by another previous checkpoint. A
  // record without the key under an accuracy of two days also reaches the deadline.
  if (first === 'content' && second === 'deadline') source.accuracyMicros = 172800000000;
  return {id: `${first}-and-${second}`, proof: one.proof ?? other.proof ?? 'ordinary',
    ...(ed25519 && verificationTime ? {previousCheckpoint: 'inconsistentPreviousCheckpointBase64'} :
      verificationTime && {verificationTime}),
    timeSource: source, expected: conditions[first][0]};
}
const names = Object.keys(conditions);
const logTime = [
  ...[['operator', 'ed25519'], ['operator', 'no-accuracy'], ['operator', 'low-accuracy'], ['operator', 'content'],
    ['ed25519', 'no-accuracy'], ['ed25519', 'low-accuracy'], ['no-accuracy', 'content'], ['low-accuracy', 'content'],
    ...names.slice(1).map(name => ['another-source', name]),
    ...['operator', 'ed25519', 'no-accuracy', 'low-accuracy'].map(name => [name, 'proof']), ['proof', 'content'],
    ['operator', 'deadline'], ['low-accuracy', 'deadline'], ['content', 'deadline']].map(pair => both(...pair)),
  {id: 'record-with-its-key', proof: 'ordinary', timeSource: usual, expected: 'counts'},
  {id: 'record-with-another-key', proof: 'anotherKey', timeSource: usual, expected: 'content-not-covered'},
  {id: 'record-with-another-content', proof: 'anotherContent', timeSource: usual, expected: 'content-not-covered'},
];

const {key: _, ...source} = usual;
const {accuracyMicros, ...withoutAccuracy} = source;
const storedProof = (id, use, old, expected) => ({id, use, sources: {old, new: null}, expected});
const storedProofs = [
  storedProof('operator-and-no-accuracy', 'older-before', {...withoutAccuracy, operatorIndependent: false}, 'operator-not-independent'),
  storedProof('operator-and-low-accuracy', 'older-before', {accuracyMicros: 999999, operatorIndependent: false}, 'operator-not-independent'),
  storedProof('operator-and-deadline', 'older-after', {...source, operatorIndependent: false}, 'operator-not-independent'),
  storedProof('low-accuracy-and-deadline', 'older-after', {...source, accuracyMicros: 999999}, 'accuracy-below-one-second'),
  storedProof('proof-and-no-source', 'accepted-earlier', null, 'proof-refused'),
];
const END = JUNE, SEPTEMBER = '2027-09-01T00:00:00Z';
const storedEnd = [[1, 'below', 'first', 'counts'], [1, 'below', 'second', 'checkpoint-not-covered'],
  [3, 'at', 'second', 'counts'], [3, 'at', 'first', 'checkpoint-not-covered']].map(([index, place, name, expected]) => ({
  id: `index-${place}-the-first-size-${name}-checkpoint-covered`, use: 'old-key-covers', proof: `5/${index}`,
  sources: {old: {...source, trustedUntil: END}, new: null}, validationTime: SEPTEMBER,
  ...under(`${name}CheckpointOldKey`), expected: {oldKey: expected, newKey: 'not-a-time-source'}}));

const point = (id, name, trusted, expected) => ({id, validationTime: JUNE, ...under(name, trusted), expected});
const checkpoints = [
  point('another-key-and-another-checkpoint', 'otherKeyAndCheckpoint', ['root'], 'log-key-not-covered'),
  point('record-and-chain', 'signatureOnly', [], 'checkpoint-record'),
];

const CHAIN_AFTER = '2028-06-01T00:00:00Z';
const chain = (id, expected, links, more = {}) => ({id, vector: 'timestamp-token-chain.json', validationTime: CHAIN_AFTER,
  evidence: {record: 'operation', chain: links.map(([name, record]) => ({token: name, ...(record && {record})})),
    root: 'second', trusted: more.trusted ?? ['first', 'second']}, ...more.item, expected});
const [first, wrongRecord] = [['first'], ['renewal:operation', 'operation']];
const chainCases = [
  chain('form-and-no-token', 'revocation-form', [], {item: badForm}),
  chain('form-and-renewal-record', 'revocation-form', [first, wrongRecord], {item: badForm}),
  chain('no-token-and-root', 'no-token', [], {trusted: ['first']}),
  chain('renewal-record-and-root', 'renewal-record', [first, wrongRecord], {trusted: ['first']}),
  chain('another-token-and-root', 'token-not-covered', [first, ['renewal:another', 'another']], {trusted: ['first']}),
  chain('another-token-and-not-verified', 'token-not-covered', [first, ['renewal:first', 'another']]),
  chain('root-and-not-verified', 'root-not-trusted', [first, ['renewal:another', 'first']], {trusted: ['first']}),
  chain('first-after-the-deadline-and-second-not-verified', 'after-the-deadline', [['atTheDeadline'], ['renewal:first', 'atTheDeadline']]),
  {id: 'first-after-the-deadline-and-certificates-ended', vector: 'timestamp-token-chain.json',
    validationTime: '2027-12-01T00:00:01Z', evidence: {record: 'operation', chain: [{token: 'atTheDeadline'}],
      root: 'first', trusted: ['first']}, expected: 'after-the-deadline'},
  {id: 'certificates-ended-and-revoked', vector: 'timestamp-certificate-revoked.json', validationTime: '2050-01-01T00:00:00Z',
    evidence: {record: 'operation', chain: [{token: 'operation'}], root: 'root', trusted: ['root']},
    revocations: [{certificate: 'first', revokedAt: '2026-11-01T00:00:00Z', reason: 4}], expected: 'certificates-ended'},
];

const ended = {...usual, trustedUntil: END};
const keyItem = (id, expected, validationTime, record, {trusted = ['first'], token: name = record, timeSource = ended,
  chainRule} = {}) => ({id, proof: 'ordinary', timeSource, ...(validationTime && {validationTime}),
  ...(record && {evidence: {record, chain: [{token: name}], root: 'first', trusted}}), expected,
  ...(chainRule && {chainRule})});
const none = {trusted: []};
const [KEY, NOTE] = ['log-key-not-covered', 'checkpoint-not-covered'];
const keyEnd = [
  keyItem('no-end-and-no-validation-time', 'counts', undefined, undefined, {timeSource: usual}),
  keyItem('no-end-and-every-evidence-rule', 'counts', SEPTEMBER, 'commonNewKey', {...none, timeSource: usual}),
  keyItem('at-the-end-and-record', 'counts', END, 'olderFormat'),
  keyItem('at-the-end-and-another-key', 'counts', END, 'anotherKey'),
  keyItem('at-the-end-and-another-checkpoint', 'counts', END, 'anotherTime'),
  keyItem('at-the-end-and-chain', 'counts', END, 'ordinary', none),
  keyItem('record-and-chain', 'time-record', SEPTEMBER, 'olderFormat', none),
  keyItem('another-key-and-another-checkpoint', KEY, SEPTEMBER, 'commonNewKey'),
  keyItem('another-key-and-chain', KEY, SEPTEMBER, 'anotherKey', none),
  keyItem('another-checkpoint-and-chain', NOTE, SEPTEMBER, 'anotherTime', none),
  keyItem('chain-and-checkpoint-after-the-token', 'token-chain', '2027-12-01T00:00:01Z', 'ordinary',
    {token: 'beforeTheCheckpoint', chainRule: 'certificates-ended'}),
];

const vector = {
  scope: 'The order of the rules of the example callers. In most cases two rules fail and every rule between them holds, and expected is the result by the first of the two. The other cases hold one condition of a caller on its own. A test signer issued the ML-DSA-87 timestamp tokens and chose every genTime; no TSA took part. The key of the two new log checkpoints derives from a published label, so it is no key to trust. No RSA or Ed25519 signature was made for this vector. The rules belong to this component.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  certificatesDerBase64: rsaValidity.certificatesDerBase64,
  rootsDerBase64: {root: authority.certificate.toString('base64')},
  recordsBase64: Object.fromEntries(Object.entries(records).map(([name, value]) => [name, value.toString('base64')])),
  tokens,
  covered: {anotherKey: {content: 'operation-evidence.json with the public key of optional-jws.json',
    bytesBase64: anotherKey.toString('base64')},
  anotherContent: {content: 'operation-evidence.json with another last byte in the signed content',
    bytesBase64: anotherContent.toString('base64')}},
  proofs: {anotherKey: proofOver('anotherKey', anotherKey),
    anotherContent: proofOver('anotherContent', anotherContent)},
  firstToken,
  olderCaller,
  jwsSignature,
  logTime,
  storedProofs,
  storedEnd,
  checkpoints,
  chains: chainCases,
  keyEnd,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/caller-rule-order.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
