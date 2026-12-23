import assert from 'node:assert/strict';
import {X509Certificate, createHash, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {inspectSyntheticOperation} from './evidence.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const vector = JSON.parse(read('timestamp-coverage.json'));
const snapshot = read('operation-evidence.json');
const otherSnapshot = Buffer.from(snapshot.toString('utf8').replace(
  JSON.parse(snapshot).signingOperation.signatureHex,
  JSON.parse(read('optional-jws.json')).signatureHex), 'utf8');
const digest = (algorithm, value) => createHash(algorithm).update(value).digest('hex');
const base64 = value => Buffer.from(value, 'base64');
const anchor = base64(vector.trustAnchorDerBase64);
const tokenBytes = name => base64(vector.tokens[name].tokenDerBase64);

// Strict DER for the fixed tokens: definite minimal lengths, no trailing bytes.
function elements(bytes) {
  const result = [];
  for (let rest = bytes; rest.length !== 0;) {
    let length = rest[1];
    let header = 2;
    if (length >= 0x80) {
      header += length & 0x7f;
      assert(header > 2 && header <= 5 && rest.length >= header, 'DER length form');
      length = rest.readUIntBE(2, header - 2);
      assert(length >= 0x80 && length >= 2 ** (8 * (header - 3)), 'DER minimal length');
    }
    assert(length <= rest.length - header, 'DER content length');
    result.push({tag: rest[0], raw: rest.subarray(0, header + length),
      content: rest.subarray(header, header + length)});
    rest = rest.subarray(header + length);
  }
  return result;
}

function open(node, ...tags) {
  const list = elements(node.content);
  assert.deepEqual(list.map(item => item.tag), tags, 'DER structure');
  return list;
}

const SHA512 = '300b0609608648016503040203';
const ML_DSA_87 = '300b0609608648016503040313';
const TST_INFO = '060b2a864886f70d0109100104';
const rawHex = node => node.raw.toString('hex');

// Checks these fixed synthetic tokens only. It is not a general RFC 3161
// verifier: requests, policy, certificate identifiers and purposes are not read.
function checkFixedToken(token, coveredBytes, anchorBytes) {
  const [contentInfo, ...trailing] = elements(token);
  assert.equal(trailing.length, 0, 'trailing token bytes');
  const [contentType, wrapped] = open(contentInfo, 0x06, 0xa0);
  assert.equal(rawHex(contentType), '06092a864886f70d010702', 'signed-data');
  const [signedData] = open(wrapped, 0x30);
  const [, , encapsulated, certificates, signerInfos] =
    open(signedData, 0x02, 0x31, 0x30, 0xa0, 0x31);
  const [eContentType, eContent] = open(encapsulated, 0x06, 0xa0);
  assert.equal(rawHex(eContentType), TST_INFO, 'eContentType');
  const [{content: info}] = open(eContent, 0x04);
  const [certificateNode] = open(certificates, 0x30);
  const [signerInfo] = open(signerInfos, 0x30);
  const [, , digestAlgorithm, signedAttributes, signatureAlgorithm, signature] =
    open(signerInfo, 0x02, 0x30, 0x30, 0xa0, 0x30, 0x04);
  assert.equal(rawHex(digestAlgorithm), SHA512, 'digest algorithm');
  assert.equal(rawHex(signatureAlgorithm), ML_DSA_87, 'signature algorithm');

  const signer = new X509Certificate(certificateNode.raw);
  const root = new X509Certificate(anchorBytes);
  assert.equal(root.publicKey.asymmetricKeyType, 'ml-dsa-87');
  assert.equal(signer.publicKey.asymmetricKeyType, 'ml-dsa-87');
  assert(root.ca && signer.checkIssued(root) && signer.verify(root.publicKey), 'certificate chain');

  const attributes = new Map(elements(signedAttributes.content).map(node => {
    const [type, values] = open(node, 0x06, 0x31);
    return [rawHex(type), values.content];
  }));
  assert.equal(attributes.get('06092a864886f70d010903')?.toString('hex'), TST_INFO,
    'content-type attribute');
  assert.equal(attributes.get('06092a864886f70d010904')?.toString('hex'),
    '0440' + digest('sha512', info), 'message digest');
  // RFC 5652 section 5.4: the signed bytes carry the SET OF tag, not [0].
  const signedBytes = Buffer.from(signedAttributes.raw);
  signedBytes[0] = 0x31;
  assert(verify(null, signedBytes, signer.publicKey, signature.content), 'CMS signature');

  const [tstInfo] = elements(info);
  const [, , messageImprint, , genTime, accuracy] =
    open(tstInfo, 0x02, 0x06, 0x30, 0x02, 0x18, 0x30, 0x02);
  assert.equal(rawHex(messageImprint), '304f' + SHA512 + '0440' + digest('sha512', coveredBytes),
    'message imprint');
  const text = genTime.content.toString('ascii');
  const parts = /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/.exec(text);
  assert(parts, 'genTime');
  const [seconds] = open(accuracy, 0x02);
  assert(seconds.content.length === 1 && seconds.content[0] < 0x80, 'accuracy');
  // RFC 3161 section 2.4.2: genTime plus accuracy bounds the creation time.
  return {genTime: text, upperBound: Date.parse(
    `${parts[1]}-${parts[2]}-${parts[3]}T${parts[4]}:${parts[5]}:${parts[6]}Z`) +
    seconds.content[0] * 1000};
}

const noPolicy = {requireAttestation: false, requireUserPresence: false,
  requireUserVerification: false, requireAssociatedWebAuthnResult: false};
const listed = bytes => inspectSyntheticOperation(JSON.parse(bytes), noPolicy).classicalSignatures;

// Binds the covered bytes to one signature listed in classicalSignatures.
function coveredSignature(bytes, {signatureHash}) {
  const signature = Buffer.from(JSON.parse(bytes).signingOperation.signatureHex, 'hex');
  assert.equal(signature.length, 64);
  assert.equal(digest('sha256', signature), signatureHash, 'covered signature');
  return signatureHash;
}

// Example caller: verify the assertion, bind the token to it, then compare the
// latest possible token time with the tier A deadline.
function counts(token, deadline = vector.classicalDeadline) {
  const [signature] = listed(snapshot);
  if (signature === undefined || token === null) return false;
  const {upperBound} = checkFixedToken(token, snapshot, anchor);
  coveredSignature(snapshot, signature);
  return upperBound < Date.parse(deadline);
}

test('coverage vector pins the operation record and states synthetic times', () => {
  assert.equal(snapshot.length, vector.snapshot.bytes);
  assert.equal(digest('sha512', snapshot), vector.snapshot.sha512);
  assert.equal(otherSnapshot.length, vector.otherSnapshot.bytes);
  assert.equal(digest('sha512', otherSnapshot), vector.otherSnapshot.sha512);
  assert.equal(vector.genTimeIsSynthetic, true);
  for (const [name, item] of Object.entries(vector.tokens))
    assert.equal(digest('sha256', tokenBytes(name)), item.tokenDerSha256);
  const {genTime, upperBound} = checkFixedToken(tokenBytes('beforeDeadline'), snapshot, anchor);
  assert.equal(genTime, vector.tokens.beforeDeadline.genTime);
  assert(upperBound > Date.parse(vector.snapshot.firstCommittedAt));
});

test('ML-DSA-87 token before the deadline keeps the listed Ed25519 signature countable', () => {
  const [signature] = listed(snapshot);
  assert.deepEqual(signature, {algorithm: 'ed25519', role: 'sign-extension-operation',
    signatureHash: vector.snapshot.signatureHash});
  assert.equal(coveredSignature(snapshot, signature), vector.snapshot.signatureHash);
  assert.equal(counts(tokenBytes('beforeDeadline')), true);
});

test('signature without a token does not count', () => {
  assert.equal(counts(null), false);
});

test('token whose upper bound equals the deadline does not count', () => {
  assert.equal(counts(tokenBytes('atDeadline')), false);
  assert.equal(counts(tokenBytes('atDeadline'), '2026-12-02T00:00:01Z'), true);
});

test('token whose upper bound is one second late does not count', () => {
  assert.equal(counts(tokenBytes('afterDeadline')), false);
  assert.equal(counts(tokenBytes('afterDeadline'), '2026-12-02T00:00:02Z'), true);
});

test('late token with a backdated genTime breaks the message digest', () => {
  const token = tokenBytes('afterDeadline');
  token.write('20261201000000Z', token.indexOf('20261202000000Z', 0, 'ascii'), 'ascii');
  assert.throws(() => counts(token), /message digest/);
});

test('valid token over a record with another signature does not cover the listed one', () => {
  const token = tokenBytes('otherSignature');
  checkFixedToken(token, otherSnapshot, anchor);
  assert.throws(() => coveredSignature(otherSnapshot, listed(snapshot)[0]), /covered signature/);
  assert.throws(() => counts(token), /message imprint/);
});

test('changed covered byte breaks the message imprint', () => {
  const changed = Buffer.from(snapshot);
  changed[changed.length - 1] ^= 1;
  assert.throws(() => checkFixedToken(tokenBytes('beforeDeadline'), changed, anchor),
    /message imprint/);
});

test('changed CMS signature octet is rejected', () => {
  const token = tokenBytes('beforeDeadline');
  token[token.length - 1] ^= 1;
  assert.throws(() => checkFixedToken(token, snapshot, anchor), /CMS signature/);
});

test('unrelated test root with the same name is rejected', () => {
  assert.throws(() => checkFixedToken(tokenBytes('beforeDeadline'), snapshot,
    base64(vector.unrelatedAnchorDerBase64)), /certificate chain/);
});
