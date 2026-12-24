import assert from 'node:assert/strict';
import {X509Certificate, createHash, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {checkFixedToken, elements, isBefore, latestTime, open}
  from './fixed-timestamp-token.mjs';
import {freezeSyntheticOuterEvidence, restoreSyntheticOuterEvidence} from './outer-evidence.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('first-token-renewal.json');
const form = load('timestamp-token-form.json');
const responses = load('optional-jws-response.json');
const later = load('later-timestamp.json');
const jwsVector = load('optional-jws.json');
const base64 = value => Buffer.from(value, 'base64');
const digest = (algorithm, value) => createHash(algorithm).update(value).digest('hex');
const anchor = base64(vector.trustAnchorDerBase64);
const rsaRoot = new X509Certificate(responses.testRootPem);
const jwsKey = Buffer.from(jwsVector.publicKeySpkiDerHex, 'hex');
const snapshot = base64(later.frozenOuterSnapshotBase64);
const coveredBytes = name => base64(vector.covered[name].bytesBase64);
const utc = text => Date.parse(text.replace(
  /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/, '$1-$2-$3T$4:$5:$6Z'));
const rawHex = node => node.raw.toString('hex');
const SHA256 = /^300[bd]0609608648016503040201(?:0500)?$/;

// Verifies the fixed RSA test tokens only, with the root that the caller supplies.
function checkRsaToken(response, imprinted, root) {
  const [reply] = elements(response);
  const [, contentInfo] = open(reply, 0x30, 0x30);
  const [, wrapped] = open(contentInfo, 0x06, 0xa0);
  const [signedData] = open(wrapped, 0x30);
  const [, , encapsulated, certificates, signerInfos] =
    open(signedData, 0x02, 0x31, 0x30, 0xa0, 0x31);
  const [, eContent] = open(encapsulated, 0x06, 0xa0);
  const [{content: info}] = open(eContent, 0x04);
  const [certificateNode] = open(certificates, 0x30);
  const [signerInfo] = open(signerInfos, 0x30);
  const [, , digestAlgorithm, signedAttributes, , signature] =
    open(signerInfo, 0x02, 0x30, 0x30, 0xa0, 0x30, 0x04);
  assert.match(rawHex(digestAlgorithm), SHA256, 'RSA token digest algorithm');
  const signer = new X509Certificate(certificateNode.raw);
  assert.equal(signer.publicKey.asymmetricKeyType, 'rsa');
  assert(root.ca && signer.checkIssued(root) && signer.verify(root.publicKey), 'RSA certificate chain');
  const messageDigest = elements(signedAttributes.content).map(node => open(node, 0x06, 0x31))
    .find(([type]) => rawHex(type) === '06092a864886f70d010904');
  assert.equal(messageDigest[1].content.toString('hex'), '0420' + digest('sha256', info),
    'RSA token message digest');
  const signedBytes = Buffer.from(signedAttributes.raw);
  signedBytes[0] = 0x31;
  assert(verify('sha256', signedBytes, signer.publicKey, signature.content), 'RSA token signature');
  const [tstInfo] = elements(info);
  const [, , messageImprint, , genTime] = elements(tstInfo.content);
  const [imprintAlgorithm, imprint] = open(messageImprint, 0x30, 0x04);
  assert.match(rawHex(imprintAlgorithm), SHA256, 'RSA token imprint algorithm');
  assert.equal(imprint.content.toString('hex'), digest('sha256', imprinted), 'RSA token imprint');
  return {signer, signature: signature.content, genTime: utc(genTime.content.toString('ascii'))};
}

// Reads the snapshot, root and JWS key from covered bytes; other bytes hold none of them.
function contents(bytes) {
  if (bytes.equals(snapshot)) return {snapshot: bytes};
  let value;
  try {
    value = JSON.parse(bytes.toString('utf8'));
  } catch {
    return {};
  }
  assert.equal(value.format, 'synthetic-first-token-renewal-record-v1');
  return {snapshot: base64(value.outerSnapshotBase64),
    root: base64(value.timestampRootCertificateDerBase64),
    jwsKey: value.jwsPublicKeySpkiDerBase64 && base64(value.jwsPublicKeySpkiDerBase64)};
}

function readRenewal(name) {
  if (name === 'later-timestamp.json') {
    checkRsaToken(base64(later.laterResponseDerBase64), snapshot, rsaRoot);
    return {postQuantum: false, latest: null, held: contents(snapshot)};
  }
  const late = form.renewals[name];
  const token = late ?? vector.tokens[name];
  const bytes = coveredBytes(late ? 'snapshotAndRoot' : token.covered);
  const latest = latestTime(checkFixedToken(base64(token.tokenDerBase64), bytes,
    late ? base64(form.trustAnchorDerBase64) : anchor));
  return {postQuantum: true, latest, held: contents(bytes)};
}

// Example caller. The first token holds two RSA signatures, on the token and on
// the TSA certificate. Both keep counting only through one renewal that covers
// the exact snapshot and the root, before the deadline and the certificate end.
function firstToken(name, deadline = vector.timestampDeadline) {
  const outer = restoreSyntheticOuterEvidence(snapshot);
  const first = checkRsaToken(Buffer.from(outer.timestampResponseDerBytes()),
    outer.compactJwsBytes(), rsaRoot);
  if (name === null) return 'no-renewal';
  const {postQuantum, latest, held} = readRenewal(name);
  if (!postQuantum) return 'renewal-not-post-quantum';
  if (!isBefore(latest, deadline) || !isBefore(latest, first.signer.validTo))
    return 'renewal-too-late';
  if (!held.snapshot?.equals(snapshot)) return 'snapshot-not-covered';
  if (!held.root?.equals(rsaRoot.raw)) return 'root-not-covered';
  return 'counts';
}

// The JWS signature needs its own coverage before the earlier tier A deadline,
// over bytes that also hold its public key. The RSA token gives no time for it.
function jwsSignature(name, deadline = vector.jwsDeadline) {
  if (name === null) return 'does-not-count';
  const {latest, held} = readRenewal(name);
  return isBefore(latest, deadline) &&
    held.snapshot?.equals(snapshot) && held.jwsKey?.equals(jwsKey) ? 'counts' : 'does-not-count';
}

test('the first token and its TSA certificate verify under the RSA test root', () => {
  const outer = restoreSyntheticOuterEvidence(snapshot);
  const response = Buffer.from(outer.timestampResponseDerBytes());
  const jws = Buffer.from(outer.compactJwsBytes());
  const first = checkRsaToken(response, jws, rsaRoot);
  assert(first.genTime < Date.parse(vector.jwsDeadline));
  assert.deepEqual(first.signer.raw, new X509Certificate(responses.testLeafPem).raw);
  assert.deepEqual(first.signature, coveredBytes('signatureOnly'));
  const changed = Buffer.from(response);
  changed[changed.length - 1] ^= 1;
  assert.throws(() => checkRsaToken(changed, jws, rsaRoot), /RSA token signature/);
  assert.throws(() => checkRsaToken(response, jws, new X509Certificate(responses.otherTestRootPem)),
    /RSA certificate chain/);
  const otherJws = Buffer.from(jws);
  otherJws[0] ^= 1;
  assert.throws(() => checkRsaToken(response, otherJws, rsaRoot), {message: /^RSA token imprint/});
});

test('the snapshot holds the TSA certificate but neither the root nor the JWS key', () => {
  const outer = restoreSyntheticOuterEvidence(snapshot);
  const fields = [outer.compactJwsBytes(), outer.timestampRequestDerBytes(),
    outer.timestampResponseDerBytes(), outer.unverifiedLogArtifactBytes()].map(Buffer.from);
  assert(fields.some(field => field.includes(new X509Certificate(responses.testLeafPem).raw)));
  for (const absent of [rsaRoot.raw, jwsKey, jwsKey.subarray(-32)])
    assert.equal(fields.some(field => field.includes(absent)), false);
});

test('every renewal token is valid for its covered bytes', () => {
  for (const [name, item] of Object.entries(vector.covered)) {
    assert.equal(coveredBytes(name).length, item.bytes, name);
    assert.equal(digest('sha512', coveredBytes(name)), item.sha512, name);
  }
  const generated = Date.parse(vector.generatedAt);
  for (const [name, token] of Object.entries(vector.tokens)) {
    const bytes = base64(token.tokenDerBase64);
    assert.equal(digest('sha256', bytes), token.tokenDerSha256, name);
    const {genTime} = checkFixedToken(bytes, coveredBytes(token.covered), anchor);
    assert.equal(genTime, token.genTime, name);
    assert.equal(utc(genTime) === generated, !vector.syntheticGenTimes.includes(name), name);
  }
  assert(generated > Date.parse(vector.jwsDeadline));
});

test('the first token counts only through a complete and timely renewal', async context => {
  for (const item of vector.cases)
    await context.test(item.id, () => assert.deepEqual({firstToken: firstToken(item.renewal),
      jwsSignature: jwsSignature(item.renewal)},
    {firstToken: item.firstToken, jwsSignature: item.jwsSignature}));
});

test('another valid first transaction restores the same JWS from a different snapshot', () => {
  const other = contents(coveredBytes('otherSnapshot')).snapshot;
  assert.notDeepEqual(other, snapshot);
  const outer = restoreSyntheticOuterEvidence(other);
  const jws = Buffer.from(outer.compactJwsBytes());
  assert.equal(jws.toString('ascii'), jwsVector.compactAscii);
  checkRsaToken(Buffer.from(outer.timestampResponseDerBytes()), jws, rsaRoot);
});

test('time alone keeps the renewal from covering the JWS signature', () => {
  const afterRenewal = vector.timestampDeadline;
  assert.equal(jwsSignature('renewalWithJwsKey', afterRenewal), 'counts');
  assert.equal(jwsSignature('renewal', afterRenewal), 'does-not-count');
});

test('the RSA second token gives no post-quantum time', () => {
  const {postQuantum, latest} = readRenewal('later-timestamp.json');
  assert.equal(postQuantum, false);
  assert.equal(latest, null);
  assert.equal(firstToken('later-timestamp.json', '2040-01-01T00:00:00Z'), 'renewal-not-post-quantum');
});

test('a renewal must be earlier than the end of the TSA certificate', () => {
  assert.equal(new X509Certificate(responses.testLeafPem).validTo, 'Nov 24 01:33:33 2036 GMT');
  const deadline = '2040-01-01T00:00:00Z';
  assert.equal(firstToken('beforeCertificateEnd', deadline), 'counts');
  assert.equal(firstToken('atCertificateEnd', deadline), 'renewal-too-late');
});

test('a TSA certificate exchanged in the snapshot breaks the renewal, not the RSA token', () => {
  const outer = restoreSyntheticOuterEvidence(snapshot);
  const response = base64(responses.essCertIdMismatchResponseDerBase64);
  const jws = Buffer.from(outer.compactJwsBytes());
  const {signer} = checkRsaToken(response, jws, rsaRoot);
  assert.notDeepEqual(signer.raw, new X509Certificate(responses.testLeafPem).raw);
  const exchanged = freezeSyntheticOuterEvidence(jws, outer.timestampRequestDerBytes())
    .withTimestampResponse(response).withUnverifiedLogArtifact(outer.unverifiedLogArtifactBytes());
  const record = JSON.parse(coveredBytes('snapshotAndRoot'));
  assert.deepEqual(Buffer.from(JSON.stringify(record)), coveredBytes('snapshotAndRoot'));
  record.outerSnapshotBase64 = Buffer.from(exchanged.serializeBytes()).toString('base64');
  assert.throws(() => checkFixedToken(base64(vector.tokens.renewal.tokenDerBase64),
    Buffer.from(JSON.stringify(record)), anchor), /^AssertionError.*: message imprint/);
});

test('a relying party deadline and a changed covered byte change the result', () => {
  assert.equal(firstToken('renewalAtDeadline', '2027-03-15T00:00:01Z'), 'counts');
  assert.equal(firstToken('renewal', '2026-12-02T00:00:00Z'), 'renewal-too-late');
  const changed = coveredBytes('snapshotAndRoot');
  changed[changed.length - 1] ^= 1;
  assert.throws(() => checkFixedToken(base64(vector.tokens.renewal.tokenDerBase64),
    changed, anchor), /message imprint/);
});
