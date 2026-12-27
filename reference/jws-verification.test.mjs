import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {jwsSignatureAt, renewalContents} from './jws-signature.mjs';
import {restoreSyntheticOuterEvidence} from './outer-evidence.mjs';
import {chainInput, revocationInput, tokenChain} from './token-chain.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('jws-verification.json');
const jws = load('optional-jws.json');
const anyInput = load('ed25519-public-key-boundary.json').anyInputSignature;
const base64 = value => Buffer.from(value, 'base64');
const jwsOf = name => Buffer.from(restoreSyntheticOuterEvidence(base64(vector.snapshotsBase64[name]))
  .compactJwsBytes()).toString('latin1');

const inputOf = item => ({
  snapshot: base64(vector.snapshotsBase64[item.snapshot]), jwsKey: Buffer.from(vector.keysSpkiDerHex[item.key], 'hex'),
  evidence: chainInput(vector, item.evidence, {}), validationTime: item.validationTime,
  revocations: revocationInput(vector, item.revocations), deadline: vector.jwsDeadline});

// The result of the rules after the verification.
function coverageOf(item) {
  const {snapshot, jwsKey, evidence, ...others} = inputOf(item);
  if (evidence === undefined) return 'no-coverage';
  const held = renewalContents(evidence.record, snapshot);
  if (!held.snapshot?.equals(snapshot)) return 'snapshot-not-covered';
  return held.jwsKey.equals(jwsKey) ? tokenChain({...evidence, ...others}).result : 'jws-key-not-covered';
}

test('the JWS signature counts only after the caller has verified it', async context => {
  for (const item of vector.cases)
    await context.test(item.id, () => assert.equal(jwsSignatureAt(inputOf(item)), item.expected));
});

test('a token in time covers a JWS that does not count', () => {
  const covered = vector.cases.filter(({id, evidence}) => evidence?.record === id);
  assert.equal(covered.length, 13);
  for (const item of covered) assert.equal(coverageOf(item), 'counts', item.id);
});

test('each new result comes before every other result of the caller', () => {
  for (const first of Object.keys(vector.rules)) {
    const pairs = vector.cases.filter(({id}) => id.startsWith(first + '-and-') && !(id.slice(first.length + 5) in vector.rules));
    assert(pairs.every(({expected}) => expected === first));
    assert.deepEqual(pairs.map(coverageOf), Object.keys(vector.laterRules));
    assert.deepEqual(pairs.map(({id}) => id.slice(first.length + 5)), Object.keys(vector.laterRules));
  }
});

test('every signature is from an earlier vector', () => {
  const known = [jws.signatureHex, jws.reserializedSignatureHex, jws.jsonWhitespaceSignatureHex,
    anyInput.signatureHex];
  const changed = Buffer.from(jws.signatureHex, 'hex');
  changed[63] ^= 1;
  known.push(changed.toString('hex'));
  for (const name of Object.keys(vector.snapshotsBase64)) {
    const signature = Buffer.from(jwsOf(name).split('.')[2] ?? '', 'base64url').toString('hex');
    assert(known.some(one => one.startsWith(signature) || signature === one + '00'), name);
  }
  assert.equal(jwsOf('original'), jws.compactAscii);
});
