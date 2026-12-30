import assert from 'node:assert/strict';
import {createHash, createPublicKey, verify} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {equationsOf, publicKeyOf, signatureOf, torsionGeneratorHex} from '../tools/synthetic-ed25519.mjs';
import {inspectSyntheticOperation} from './evidence.mjs';
import {ed25519PublicKey, verifyEd25519} from './ed25519-public-key.mjs';
import {jwsSignatureAt} from './jws-signature.mjs';
import {verifySyntheticTiledLogProof} from './log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('ed25519-signature-equation.json');
const boundary = load('ed25519-public-key-boundary.json');
const identity = load('ed25519-identity-key.json');
const operation = load('operation-evidence.json');
const policy = {requireAttestation: false, requireUserPresence: false,
  requireUserVerification: false, requireAssociatedWebAuthnResult: false};
const cosePrefix = operation.keyGeneration.cosePublicKeyHex.slice(0, -64);

function operationWith(publicKey, message, signature) {
  const record = structuredClone(operation);
  record.keyGeneration.cosePublicKeyHex = cosePrefix + publicKey.toString('hex');
  record.signingOperation.tbsHex = message.toString('hex');
  record.signingOperation.signatureHex = signature.toString('hex');
  return inspectSyntheticOperation(record, policy);
}

function inspected(parameters) {
  const message = Buffer.from(parameters.message, 'utf8');
  const signature = signatureOf(parameters, message);
  return {message, signature, result: operationWith(publicKeyOf(parameters.keyTorsion), message, signature)};
}

// The proof of log-proof.json under another key, with a new signature of both checkpoint texts.
const stored = load('log-proof.json').proof, trust = load('log-test-policy.json');
const jws = load('optional-jws.json');
function proofWith(publicKey, currentSignature, previousSignature) {
  const note = (base64, sign) => {
    const text = Buffer.from(base64, 'base64').toString('utf8');
    const signed = Buffer.from(text.slice(0, text.lastIndexOf('\n\n') + 1), 'utf8');
    const line = Buffer.concat([Buffer.from(trust.keyIdHex, 'hex'), sign(signed)]);
    return Buffer.concat([signed, Buffer.from(`\n\u2014 ${trust.keyName} ${line.toString('base64')}\n`, 'utf8')]);
  };
  return verifySyntheticTiledLogProof(Buffer.from(jws.compactAscii, 'ascii'), {
    entryIndex: stored.entryIndex, checkpointNoteBytes: note(stored.checkpointNoteBase64, currentSignature),
    entryBundleBytes: Buffer.from(stored.entryBundleBase64, 'base64'),
    levelZeroTileBytes: Buffer.from(stored.levelZeroTileBase64, 'base64'),
    inclusionPathHex: stored.inclusionPathHex, consistencyPathHex: stored.consistencyPathHex,
  }, {origin: trust.origin, keyName: trust.keyName, keyIdHex: trust.keyIdHex,
    publicKeyRawHex: publicKey.toString('hex'),
    previousCheckpointNoteBytes: note(trust.previousCheckpointBase64, previousSignature)});
}

test('an operation signature counts by the equation without the cofactor and an R of large order', async context => {
  assert.equal(vector.privateScalar, 1);
  assert.equal(vector.torsionGeneratorHex, torsionGeneratorHex);
  for (const item of vector.cases)
    await context.test(item.id, () => {
      const {message, signature, result} = inspected(item);
      assert.deepEqual(equationsOf(message, publicKeyOf(item.keyTorsion), signature), item.equations);
      assert.deepEqual(result, {signatureMathValid: item.expected, policySatisfied: true, unmetEvidence: [],
        classicalSignatures: item.expected ? [{algorithm: 'ed25519', role: 'sign-extension-operation',
          signatureHash: createHash('sha256').update(signature).digest('hex')}] : []});
    });
});

test('the cases use each point of small order as R while the equation holds', () => {
  const used = vector.cases.filter(item => item.equations.withoutCofactor && !item.expected)
    .map(item => signatureOf(item, Buffer.from(item.message)).subarray(0, 32).toString('hex'));
  assert.deepEqual(used.sort(), boundary.smallOrderPoints.map(item => item.publicKeyHex).sort());
});

test('the Ed25519 R check uses the actual signature bytes', () => {
  const goodR = publicKeyOf(0);
  for (const item of vector.cases.filter(item => item.equations.withoutCofactor && !item.expected)) {
    const message = Buffer.from(item.message);
    const signature = signatureOf(item, message);
    const other = Buffer.concat([goodR, signature.subarray(32)]);
    for (const key of ['buffer', 'byteOffset', 'byteLength'])
      Object.defineProperty(signature, key, {value: other[key]});
    const key = ed25519PublicKey(publicKeyOf(item.keyTorsion), 'test key');
    assert.equal(verifyEd25519(message, key, signature), false, item.id);
  }
});

test('a signature that meets the equation without the cofactor also meets the one with it', () => {
  for (const {id, equations} of vector.cases)
    assert(!equations.withoutCofactor || equations.withCofactor, id);
});

test('both checkpoint signatures of a log follow the same rule', async context => {
  for (const {id, keyTorsion, current, previous, expected} of vector.checkpoints)
    await context.test(id, () => {
      const by = parameters => signed => signatureOf({keyTorsion, ...parameters}, signed);
      const verified = () => proofWith(publicKeyOf(keyTorsion), by(current), by(previous));
      if (expected === 'verified') assert.equal(verified().classicalSignatures.length, 2);
      else assert.throws(verified, {name: 'TypeError', message: expected});
    });
});

// The signature of ed25519-identity-key.json. The key of publicKeyOf(0) is the base point.
assert.deepEqual([identity.rScalar, identity.s], [1, 1]);
const forAnyMessage = Buffer.concat([publicKeyOf(0), Buffer.of(1), Buffer.alloc(31)]);
const spki = publicKey => Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), publicKey]);

test('only the check of the key refuses the identity as a key', async context => {
  const snapshot = JSON.parse(Buffer.from(load('jws-verification.json').snapshotsBase64.original, 'base64'));
  const [header, payload] = jws.compactAscii.split('.');
  const text = [header, payload, forAnyMessage.toString('base64url')].join('.');
  const held = Buffer.from(JSON.stringify({...snapshot, compactJwsBase64: Buffer.from(text).toString('base64')}));
  const calls = {
    jws: publicKey => jwsSignatureAt({snapshot: held, jwsKey: spki(publicKey), validationTime: '2026-12-15T00:00:00Z'}),
    operation: publicKey => operationWith(publicKey, Buffer.from('any message'), forAnyMessage),
    checkpoints: publicKey => proofWith(publicKey, () => forAnyMessage, () => forAnyMessage),
  };
  for (const {id, place, publicKeyHex, expected} of identity.cases)
    await context.test(id, () => {
      const call = () => calls[place](Buffer.from(publicKeyHex, 'hex'));
      if (place === 'jws') assert.equal(call(), expected);
      else assert.throws(call, {name: 'TypeError', message: expected});
    });
});

test('one signature meets the equation for every message under the identity', () => {
  const observed = boundary.anyInputSignature.observedRuntimeVerification
    .find(({node}) => node === process.versions.node);
  const encodings = [...new Set(identity.cases.map(({publicKeyHex}) => publicKeyHex))];
  assert.deepEqual(encodings, boundary.anyInputSignature.identityEncodingsHex);
  assert(!boundary.smallOrderPoints.some(({publicKeyHex}) => forAnyMessage.toString('hex').startsWith(publicKeyHex)));
  for (const message of ['', 'a', 'any message'].map(content => Buffer.from(content))) {
    assert.deepEqual(Object.values(equationsOf(message, Buffer.from(encodings[0], 'hex'), forAnyMessage)),
      [true, true, true]);
    for (const encoding of observed ? encodings : []) {
      const key = createPublicKey({key: spki(Buffer.from(encoding, 'hex')), format: 'der', type: 'spki'});
      assert.equal(verify(null, message, key, forAnyMessage), observed.acceptsUnrelatedInputs);
    }
  }
});
