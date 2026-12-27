import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {readCoveredRecord, readOperationRecord} from './covered-record.mjs';
import {inspectSyntheticOperation} from './evidence.mjs';
import {checkFixedToken, isBefore, latestTime, withinValidity} from './fixed-timestamp-token.mjs';
import {chainInput, revocationInput, tokenChain} from './token-chain.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const vector = JSON.parse(read('timestamp-coverage.json'));
const validity = JSON.parse(read('timestamp-certificate-validity.json'));
const recordForm = JSON.parse(read('covered-record-form.json'));
const contentOf = JSON.parse(read('operation-record-content.json'));
const snapshot = read('operation-evidence.json');
const otherSnapshot = Buffer.from(snapshot.toString('utf8').replace(
  JSON.parse(snapshot).signingOperation.signatureHex,
  JSON.parse(read('optional-jws.json')).signatureHex), 'utf8');
const digest = (algorithm, value) => createHash(algorithm).update(value).digest('hex');
const base64 = value => Buffer.from(value, 'base64');
const anchor = base64(vector.trustAnchorDerBase64);
const tokenBytes = name => base64(vector.tokens[name].tokenDerBase64);

const noPolicy = {requireAttestation: false, requireUserPresence: false,
  requireUserVerification: false, requireAssociatedWebAuthnResult: false};
const listed = bytes =>
  inspectSyntheticOperation(readCoveredRecord(bytes), noPolicy).classicalSignatures;

// Binds the covered bytes to one signature listed in classicalSignatures, to the public key
// under which it was verified and to the signed content. No other member is compared.
function coveredSignature(bytes, {signatureHash}) {
  const {signature, publicKey, content} = readOperationRecord(bytes);
  const verified = readOperationRecord(snapshot);
  assert.equal(signature.length, 64);
  assert.equal(digest('sha256', signature), signatureHash, 'covered signature');
  assert(publicKey.equals(verified.publicKey), 'covered public key');
  assert(content.equals(verified.content), 'covered content');
  return signatureHash;
}

function holdsTheSignature(bytes) {
  try {
    return coveredSignature(bytes, listed(snapshot)[0]) !== undefined;
  } catch {
    return false;
  }
}

// Example caller: verify the assertion, bind the token to it, compare the latest
// possible token time with the tier A deadline, and require the token to be from the
// validity period of its certificates. A record with another form covers nothing.
function counts(token, deadline = vector.classicalDeadline, root = anchor, bytes = snapshot) {
  if (token === null) return false;
  const time = checkFixedToken(token, bytes, root);
  return holdsTheSignature(bytes) && isBefore(latestTime(time), deadline) && withinValidity(time);
}

// Example caller with a validation time. The signature has no time of its own, so without
// evidence it never counts.
function operationSignatureAt(validationTime, evidence, revocations) {
  if (evidence === undefined) return 'no-coverage';
  if (!holdsTheSignature(evidence.record)) return 'content-not-covered';
  return tokenChain({...evidence, validationTime, revocations, deadline: contentOf.operationDeadline}).result;
}

test('coverage vector pins the operation record and states synthetic times', () => {
  assert.equal(snapshot.length, vector.snapshot.bytes);
  assert.equal(digest('sha512', snapshot), vector.snapshot.sha512);
  assert.equal(otherSnapshot.length, vector.otherSnapshot.bytes);
  assert.equal(digest('sha512', otherSnapshot), vector.otherSnapshot.sha512);
  assert.equal(vector.genTimeIsSynthetic, true);
  for (const [name, item] of Object.entries(vector.tokens))
    assert.equal(digest('sha256', tokenBytes(name)), item.tokenDerSha256);
  const time = checkFixedToken(tokenBytes('beforeDeadline'), snapshot, anchor);
  assert.equal(time.genTime, vector.tokens.beforeDeadline.genTime);
  assert(!isBefore(latestTime(time), vector.snapshot.firstCommittedAt));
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

test('token dated before its certificate does not count', () => {
  const {token, certificates} = validity.cases.find(({id}) => id === 'certificate-from-the-deadline');
  const root = base64(validity.certificates[certificates].rootDerBase64);
  assert.equal(token.genTime, vector.tokens.beforeDeadline.genTime);
  assert.equal(counts(base64(token.tokenDerBase64), vector.classicalDeadline, root), false);
});

test('only a record that all JSON parsers read alike covers the signature', async context => {
  for (const {id, expected, recordBase64, token} of recordForm.operation)
    await context.test(id, () => assert.equal(counts(base64(token.tokenDerBase64),
      vector.classicalDeadline, base64(recordForm.trustAnchorDerBase64), base64(recordBase64)),
    expected === 'covers'));
});

test('a token covers the signature only with its public key and the signed content', async context => {
  const firstRoot = base64(contentOf.rootsDerBase64.first);
  for (const {id, validationTime, evidence, revocations, expected} of contentOf.cases)
    await context.test(id, () => {
      const input = chainInput(contentOf, evidence, {operation: snapshot});
      assert.deepEqual({
        withoutAValidationTime: counts(input?.chain[0].token ?? null, contentOf.operationDeadline,
          firstRoot, input?.record),
        atTheValidationTime: operationSignatureAt(validationTime, input, revocationInput(contentOf, revocations)),
      }, expected);
    });
});

test('the content vector changes only the stated members of the operation record', () => {
  assert.deepEqual([contentOf.issuedByTsa, contentOf.timesAreSynthetic, contentOf.operationDeadline],
    [false, true, vector.classicalDeadline]);
  const record = name => base64(contentOf.recordsBase64[name]);
  assert.deepEqual(record('anotherSignature'), otherSnapshot);
  assert.deepEqual(readCoveredRecord(record('reordered')), JSON.parse(snapshot));
  const stored = readOperationRecord(snapshot);
  for (const name of ['anotherKey', 'oneBitOfTheKey', 'anotherKeyAlgorithm', 'anotherContent',
    'longerContent', 'shorterContent', 'anotherKeyAndContent']) {
    assert.deepEqual(readOperationRecord(record(name)).signature, stored.signature, name);
    // A caller that verifies the assertion in the covered bytes gets no signature from them.
    let own = [];
    try {
      own = listed(record(name));
    } catch (error) {
      assert.match(error.message, /synthetic COSE_Key/, name);
    }
    assert.deepEqual(own, [], name);
  }
  // The covered bytes need not be a record that passes the inspection on its own.
  for (const name of ['anotherAlgorithmName', 'anotherCredential', 'anotherPolicy'])
    assert.deepEqual(readOperationRecord(record(name)), stored, name);
  assert.throws(() => listed(record('anotherAlgorithmName')), /Only the synthetic Ed25519 fixture is selected/);
  for (const [name, {tokenDerSha256}] of Object.entries(contentOf.tokens))
    assert.equal(digest('sha256', base64(contentOf.tokens[name].tokenDerBase64)), tokenDerSha256, name);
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
