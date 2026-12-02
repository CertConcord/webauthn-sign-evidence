import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {verifySyntheticTiledLogProof} from './log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL(`../vectors/${name}`, import.meta.url)));
const vector = load('log-proof.json');
const boundary = load('log-path-count-boundary.json');
const sevenLeaf = load('log-proof-rfc6962-example.json');
const policyVector = load('log-test-policy.json');
const jws = Buffer.from(load('optional-jws.json').compactAscii, 'ascii');
const decode = value => Buffer.from(value, 'base64');
const proof = () => ({
  entryIndex: vector.proof.entryIndex,
  checkpointNoteBytes: decode(vector.proof.checkpointNoteBase64),
  entryBundleBytes: decode(vector.proof.entryBundleBase64),
  levelZeroTileBytes: decode(vector.proof.levelZeroTileBase64),
  inclusionPathHex: [...vector.proof.inclusionPathHex],
  consistencyPathHex: [...vector.proof.consistencyPathHex],
});
const policy = () => ({
  origin: policyVector.origin,
  keyName: policyVector.keyName,
  keyIdHex: policyVector.keyIdHex,
  publicKeyRawHex: policyVector.publicKeyRawHex,
  previousCheckpointNoteBytes: decode(policyVector.previousCheckpointBase64),
});

function observedPath(field, nodes, input = proof(), selectedPolicy = policy()) {
  let indexedReads = 0;
  input[field] = new Proxy(nodes, {get(target, property, receiver) {
    if (typeof property === 'string' && /^(?:0|[1-9][0-9]*)$/.test(property))
      indexedReads++;
    return Reflect.get(target, property, receiver);
  }});
  let result;
  let error;
  try { result = verifySyntheticTiledLogProof(jws, input, selectedPolicy); }
  catch (caught) { error = caught; }
  return {indexedReads, result, error};
}

test('signed sizes admit the exact original inclusion and consistency paths', () => {
  assert.equal(vector.previousSize, boundary.previousSize);
  assert.equal(vector.currentSize, boundary.currentSize);
  assert.equal(vector.proof.entryIndex, boundary.entryIndex);
  assert.equal(vector.proof.inclusionPathHex.length, boundary.inclusionNodes);
  assert.equal(vector.proof.consistencyPathHex.length, boundary.consistencyNodes);
  const accepted = verifySyntheticTiledLogProof(jws, proof(), policy());
  assert.equal(accepted.currentSize, boundary.currentSize);
  assert.equal(accepted.previousSize, boundary.previousSize);
});

test('seven-leaf signed shapes reject wrong counts before node decoding', () => {
  const base = {
    entryIndex: sevenLeaf.entryIndex,
    checkpointNoteBytes: decode(sevenLeaf.currentCheckpointBase64),
    entryBundleBytes: decode(sevenLeaf.entryBundleBase64),
    levelZeroTileBytes: decode(sevenLeaf.levelZeroTileBase64),
    inclusionPathHex: [...sevenLeaf.inclusionPathHex],
  };
  assert.equal(base.inclusionPathHex.length, boundary.sevenLeaf.inclusionNodes);
  for (const previousSize of [3, 4, 6]) {
    const prior = sevenLeaf.prior[previousSize];
    const selectedPolicy = {
      origin: sevenLeaf.origin, keyName: sevenLeaf.keyName,
      keyIdHex: sevenLeaf.keyIdHex,
      publicKeyRawHex: sevenLeaf.publicKeyRawHex,
      previousCheckpointNoteBytes: decode(prior.checkpointBase64),
    };
    const input = {...base, consistencyPathHex: prior.consistencyPathHex};
    assert.equal(prior.consistencyPathHex.length,
      boundary.sevenLeaf.consistencyNodesByPreviousSize[previousSize]);
    for (const [field, kind] of [
      ['inclusionPathHex', 'inclusion'],
      ['consistencyPathHex', 'consistency'],
    ]) {
      const original = input[field];
      for (const [nodes, error] of [
        [original.slice(0, -1), `Short ${kind} path`],
        [[...original, boundary.extraNodeHex], `Long ${kind} path`],
      ]) {
        const checked = observedPath(field, nodes, {...input}, selectedPolicy);
        assert.equal(checked.indexedReads, 0, `${previousSize} ${field}`);
        assert.equal(checked.error?.message, error);
      }
    }
  }
});

test('wrong path counts reject before reading any supplied node', () => {
  for (const [field, kind] of [
    ['inclusionPathHex', 'inclusion'],
    ['consistencyPathHex', 'consistency'],
  ]) {
    const original = proof()[field];
    const extra = Array(boundary.extraNodes).fill(boundary.extraNodeHex);
    const long = observedPath(field, [...original, ...extra]);
    assert.match(long.error?.message ?? '', new RegExp(`Long ${kind} path`));
    assert.equal(long.indexedReads, 0, field);
    const short = observedPath(field, original.slice(0, -1));
    assert.match(short.error?.message ?? '', new RegExp(`Short ${kind} path`));
    assert.equal(short.indexedReads, 0, field);
  }
});

test('unorderable or nonnumeric reported path lengths reject before node decoding', () => {
  const reported = new Map([
    ['NaN', NaN], ['Infinity', Infinity], ['-1', -1], ['1.5', 1.5],
    ['above-safe', Number.MAX_SAFE_INTEGER + 1],
    ['string-3', '3'], ['symbol-3', Symbol('3')],
  ]);
  for (const [field, kind] of [
    ['inclusionPathHex', 'inclusion'],
    ['consistencyPathHex', 'consistency'],
  ]) {
    for (const label of boundary.invalidReportedLengths) {
      const reportedLength = reported.get(label);
      assert(reported.has(label));
      const input = proof();
      let lengthReads = 0;
      let indexedReads = 0;
      input[field] = new Proxy(input[field], {get(target, property, receiver) {
        if (property === 'length') {
          lengthReads++;
          return reportedLength;
        }
        if (typeof property === 'string' && /^(?:0|[1-9][0-9]*)$/.test(property))
          indexedReads++;
        return Reflect.get(target, property, receiver);
      }});
      assert.throws(() => verifySyntheticTiledLogProof(jws, input, policy()),
        new RegExp(`Invalid ${kind} path length`));
      assert.equal(lengthReads, 1, `${field} ${label}`);
      assert.equal(indexedReads, 0, `${field} ${label}`);
    }
  }
});

test('right-length paths still require their original signed Merkle roots', () => {
  const changedInclusion = [...vector.proof.inclusionPathHex];
  changedInclusion[0] = boundary.extraNodeHex;
  const inclusion = observedPath('inclusionPathHex', changedInclusion);
  assert.equal(inclusion.indexedReads, boundary.inclusionNodes);
  assert.match(inclusion.error?.message ?? '', /Inclusion path/);
  const changedConsistency = [...vector.proof.consistencyPathHex];
  changedConsistency[0] = boundary.extraNodeHex;
  const consistency = observedPath('consistencyPathHex', changedConsistency);
  assert.equal(consistency.indexedReads, boundary.consistencyNodes);
  assert.match(consistency.error?.message ?? '', /consistency proof failed/);
});
