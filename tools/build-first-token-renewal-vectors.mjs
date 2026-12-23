// Builds vectors/first-token-renewal.json: ML-DSA-87 RFC 3161 tokens over the
// outer snapshot of later-timestamp.json, which holds the first RSA timestamp
// token, and the RSA test root of that token. No RSA or Ed25519 signature is made
// here. The ML-DSA-87 keys exist only in memory, so a rebuild yields a new test
// root and new, equally valid tokens. An optional argument names another output file.
import {X509Certificate} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {freezeSyntheticOuterEvidence, restoreSyntheticOuterEvidence}
  from '../reference/outer-evidence.mjs';
import {digest, issue, root} from './synthetic-timestamp.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const responses = load('optional-jws-response.json');
const later = load('later-timestamp.json');
const jwsKey = Buffer.from(load('optional-jws.json').publicKeySpkiDerHex, 'hex');
const der = pem => new X509Certificate(pem).raw;
const rsaRoot = der(responses.testRootPem);
const snapshot = Buffer.from(later.frozenOuterSnapshotBase64, 'base64');
const outer = restoreSyntheticOuterEvidence(snapshot);

// The nonce-bearing first transaction over the same JWS gives another valid snapshot.
const otherSnapshot = Buffer.from(freezeSyntheticOuterEvidence(outer.compactJwsBytes(),
  Buffer.from(responses.nonceRequestDerHex, 'hex'))
  .withTimestampResponse(Buffer.from(responses.nonceResponseDerBase64, 'base64'))
  .withUnverifiedLogArtifact(outer.unverifiedLogArtifactBytes()).serializeBytes());

const record = (outerSnapshot, rootDer, jwsPublicKey) => Buffer.from(JSON.stringify({
  format: 'synthetic-first-token-renewal-record-v1',
  outerSnapshotBase64: outerSnapshot.toString('base64'),
  timestampRootCertificateDerBase64: rootDer.toString('base64'),
  ...(jwsPublicKey && {jwsPublicKeySpkiDerBase64: jwsPublicKey.toString('base64')}),
}), 'utf8');

// The last element of the original response is its 2048-bit RSA signature value.
const response = Buffer.from(outer.timestampResponseDerBytes());
if (response.at(-260) !== 0x04 || response.readUInt16BE(response.length - 258) !== 256)
  throw new Error('Unexpected first response form');

const covered = {
  snapshotAndRoot: ['the exact outer snapshot and the RSA test root', record(snapshot, rsaRoot)],
  snapshotRootAndJwsKey: ['the exact outer snapshot, the RSA test root and the JWS public key',
    record(snapshot, rsaRoot, jwsKey)],
  snapshotOnly: ['the exact outer snapshot', snapshot],
  otherRoot: ['the exact outer snapshot with otherTestRootPem of optional-jws-response.json as the root',
    record(snapshot, der(responses.otherTestRootPem))],
  signatureOnly: ['the 256 RSA signature bytes of the first token', response.subarray(-256)],
  otherSnapshot: ['the outer snapshot of the nonce-bearing first transaction and the RSA test root',
    record(otherSnapshot, rsaRoot)],
};

const now = new Date();
const generated = now.toISOString().replace(/[-:T]/g, '').slice(0, 14) + 'Z';
const atDeadline = '20270314235959Z'; // One second of accuracy reaches the deadline.
const issued = [
  ['renewal', 'snapshotAndRoot', generated],
  ['renewalWithJwsKey', 'snapshotRootAndJwsKey', generated],
  ['renewalAtDeadline', 'snapshotAndRoot', atDeadline],
  ['snapshotOnly', 'snapshotOnly', generated], ['otherRoot', 'otherRoot', generated],
  ['signatureOnly', 'signatureOnly', generated], ['otherSnapshot', 'otherSnapshot', generated],
];
const item = (id, renewal, firstToken) =>
  ({id, renewal, firstToken, jwsSignature: 'does-not-count'});

const vector = {
  scope: 'Synthetic ML-DSA-87 RFC 3161 tokens that renew the first RSA timestamp token of later-timestamp.json. A test signer issued them and chose every genTime; no TSA took part. firstToken states whether the RSA token still counts after the deadline, or the first reason why it does not. The Ed25519 signature of the JWS does not count in any case.',
  timestampDeadline: '2027-03-15T00:00:00Z',
  jwsDeadline: '2026-12-02T00:00:00Z',
  generatedAt: now.toISOString().slice(0, 19) + 'Z',
  syntheticGenTimes: ['renewalAtDeadline'],
  issuedByTsa: false,
  trustAnchorDerBase64: root.certificate.toString('base64'),
  covered: Object.fromEntries(Object.entries(covered).map(([name, [content, bytes]]) =>
    [name, {content, bytes: bytes.length, sha512: digest('sha512', bytes),
      bytesBase64: bytes.toString('base64')}])),
  tokens: Object.fromEntries(issued.map(([name, target, genTime], index) =>
    [name, {covered: target, ...issue(covered[target][1], genTime, (0x41 + index).toString(16))}])),
  cases: [
    item('snapshot-and-root', 'renewal', 'counts'),
    item('jws-key-covered-too', 'renewalWithJwsKey', 'counts'),
    item('at-the-deadline', 'renewalAtDeadline', 'renewal-too-late'),
    item('no-renewal', null, 'no-renewal'),
    item('existing-rsa-second-token', 'later-timestamp.json', 'renewal-not-post-quantum'),
    item('snapshot-without-root', 'snapshotOnly', 'root-not-covered'),
    item('another-root', 'otherRoot', 'root-not-covered'),
    item('signature-value-only', 'signatureOnly', 'snapshot-not-covered'),
    item('another-first-transaction', 'otherSnapshot', 'snapshot-not-covered'),
  ],
};
writeFileSync(process.argv[2] ?? new URL('../vectors/first-token-renewal.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n');
