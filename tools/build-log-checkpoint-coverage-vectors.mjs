// Builds vectors/log-checkpoint-coverage.json: ML-DSA-87 RFC 3161 tokens over
// records that hold the external-log Ed25519 checkpoints of log-proof.json. No
// Ed25519 signature is made here. The token keys exist only in memory, so a
// rebuild yields a new test root and new, equally valid tokens. An optional
// argument names another output file.
import {readFileSync, writeFileSync} from 'node:fs';
import {digest, issue, root} from './synthetic-timestamp.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const log = load('log-proof.json');
const policy = load('log-test-policy.json');
const previous = policy.previousCheckpointBase64;
const current = log.proof.checkpointNoteBase64;

// The note text already names the origin, key name and key ID; it omits the key.
const record = (publicKeyRawHex, ...checkpointNotesBase64) => Buffer.from(JSON.stringify(
  {format: 'synthetic-log-checkpoint-record-v1', publicKeyRawHex, checkpointNotesBase64}), 'utf8');
const note = Buffer.from(current, 'base64').toString('utf8');
const signature = Buffer.from(note.slice(note.lastIndexOf(' ') + 1, -1), 'base64').subarray(4);
const otherText = Buffer.from(note.replace('\n5\n', '\n6\n'), 'utf8').toString('base64');
if (otherText === current || signature.length !== 64) throw new Error('Unexpected checkpoint form');

const covered = {
  bothCheckpoints: ['log key, previous and current checkpoint',
    record(policy.publicKeyRawHex, previous, current)],
  previousCheckpoint: ['log key and previous checkpoint', record(policy.publicKeyRawHex, previous)],
  currentCheckpoint: ['log key and current checkpoint', record(policy.publicKeyRawHex, current)],
  proofArtifact: ['proofArtifactBase64 of log-proof.json: current checkpoint without the log key',
    Buffer.from(log.proofArtifactBase64, 'base64')],
  signatureOnly: ['the 64 signature bytes of the current checkpoint', signature],
  otherKey: ['both checkpoints with selfSuppliedPublicKeyRawHex of log-proof.json as the key',
    record(log.selfSuppliedPublicKeyRawHex, previous, current)],
  otherSignedCheckpoint: ['log key and differentSignedCurrentCheckpointBase64 of log-proof.json',
    record(policy.publicKeyRawHex, log.differentSignedCurrentCheckpointBase64)],
  sameSignatureOtherText: ['log key and the current checkpoint with its size line changed to 6',
    record(policy.publicKeyRawHex, otherText)],
};
const before = '20261201000000Z';
const atDeadline = '20261201235959Z'; // One second of accuracy reaches the deadline.
const issued = [
  ['bothBefore', 'bothCheckpoints', before], ['bothAtDeadline', 'bothCheckpoints', atDeadline],
  ['previousBefore', 'previousCheckpoint', before],
  ['previousAtDeadline', 'previousCheckpoint', atDeadline],
  ['currentBefore', 'currentCheckpoint', before], ['proofArtifactBefore', 'proofArtifact', before],
  ['signatureOnlyBefore', 'signatureOnly', before], ['otherKeyBefore', 'otherKey', before],
  ['otherSignedCheckpointBefore', 'otherSignedCheckpoint', before],
  ['sameSignatureOtherTextBefore', 'sameSignatureOtherText', before],
];
const item = (id, tokens, previousCounts, currentCounts) =>
  ({id, tokens, counts: {previous: previousCounts, current: currentCounts}});

const vector = {
  scope: 'Synthetic ML-DSA-87 RFC 3161 tokens over records of the external-log Ed25519 checkpoints in log-proof.json and log-test-policy.json. The test root, signer and every genTime are chosen for the test; no TSA issued these tokens. counts states whether each listed checkpoint signature still counts after the deadline.',
  checkpointsFirstCommit: '240cf29',
  checkpointsFirstCommittedAt: '2026-11-27T14:28:35Z',
  classicalDeadline: '2026-12-02T00:00:00Z',
  genTimeIsSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  trustAnchorDerBase64: root.certificate.toString('base64'),
  covered: Object.fromEntries(Object.entries(covered).map(([name, [content, bytes]]) =>
    [name, {content, bytes: bytes.length, sha512: digest('sha512', bytes),
      bytesBase64: bytes.toString('base64')}])),
  tokens: Object.fromEntries(issued.map(([name, target, genTime], index) =>
    [name, {covered: target, ...issue(covered[target][1], genTime, (0x21 + index).toString(16))}])),
  cases: [
    item('one-token-over-both', ['bothBefore'], true, true),
    item('one-token-for-each', ['previousBefore', 'currentBefore'], true, true),
    item('only-the-current-checkpoint', ['currentBefore'], false, true),
    item('only-the-previous-checkpoint', ['previousBefore'], true, false),
    item('previous-token-at-the-deadline', ['previousAtDeadline', 'currentBefore'], false, true),
    item('both-at-the-deadline', ['bothAtDeadline'], false, false),
    item('no-token', [], false, false),
    item('proof-artifact-without-the-log-key', ['proofArtifactBefore'], false, false),
    item('signature-bytes-only', ['signatureOnlyBefore'], false, false),
    item('another-log-key', ['otherKeyBefore'], false, false),
    item('another-signed-checkpoint', ['otherSignedCheckpointBefore'], false, false),
    item('same-signature-under-other-text', ['sameSignatureOtherTextBefore'], false, false),
  ],
};
writeFileSync(process.argv[2] ??
  new URL('../vectors/log-checkpoint-coverage.json', import.meta.url),
JSON.stringify(vector, null, 2) + '\n');
