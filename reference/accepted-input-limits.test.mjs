import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {inspectSyntheticOperation} from './evidence.mjs';
import {checkFixedToken, elements} from './fixed-timestamp-token.mjs';
import {restoreSyntheticLogProofArtifact, verifySyntheticTiledLogProof} from './log-proof.mjs';
import {restoreSyntheticOuterEvidence} from './outer-evidence.mjs';
import {decodeSyntheticSignRequest, decodeSyntheticSignResponse} from './source-v6-cbor-boundary.mjs';
import {classifyConditionalCoseArgs} from './source-v6-cose-args-conditional.mjs';
import {decodeDraftSupportList, historicalPscpChildFormatGate} from './source-v6-model.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('accepted-input-limits.json');
const mlDsa = load('log-ml-dsa-87-checkpoint.json');
const logVector = load('log-proof.json');
const edPolicy = load('log-test-policy.json');
const operationBytes = readFileSync(new URL('../vectors/operation-evidence.json', import.meta.url));
const jws = Buffer.from(load('optional-jws.json').compactAscii, 'ascii');
const base64 = value => Buffer.from(value, 'base64');
const hex = ({hex: value, thenBytes01 = 0}) =>
  Buffer.concat([Buffer.from(value, 'hex'), Buffer.alloc(thenBytes01, 1)]);

// The message of each rule in this implementation. The messages are not an interface.
const messages = {
  'algorithm-list': 'parent algorithms must be a nonempty signed 32-bit algorithm array',
  'algorithm-long': 'A signed 32-bit trusted chosen algorithm is required',
  'artifact-bytes': 'Log proof artifact is empty or too long',
  'byte-string-type': 'Expected a definite CBOR byte string',
  'child-index': 'child matrix index is out of range',
  'der-length-form': 'DER length form',
  'map-key': 'Unexpected synthetic extension map key',
  'note-bytes': 'Checkpoint is empty or outside the synthetic size bound',
  origin: 'Unexpected checkpoint origin',
  'parent-index': 'parent matrix index is out of range',
  'timestamp-future': 'ML-DSA-87 checkpoint timestamp is in the future',
};

// Adds the signature line of an unknown key with a name of the length that is missing.
function filledNote(note, bytes) {
  const source = Buffer.from(note, 'utf8');
  if (bytes === undefined) return source;
  const [start, end] = [Buffer.from('— ', 'utf8'), Buffer.from(' AAAAAA==\n', 'ascii')];
  const name = Buffer.alloc(bytes - source.length - start.length - end.length, 'a');
  return Buffer.concat([source, start, name, end]);
}
function checkpoints({log = 'ml-dsa-87', note, previousNote, policy, proof, fillNoteToBytes}) {
  const own = log === 'ml-dsa-87';
  const {origin, keyName, keyIdHex, publicKeyRawHex, previousCheckpointBase64} = own ? mlDsa : edPolicy;
  const {entryBundleBase64, levelZeroTileBase64, ...rest} = proof ?? logVector.proof;
  const checkpointNoteBytes = filledNote(note, fillNoteToBytes);
  if (fillNoteToBytes) assert.equal(checkpointNoteBytes.length, fillNoteToBytes);
  const {previousSize, currentSize, index} = verifySyntheticTiledLogProof(jws, {...rest,
    checkpointNoteBytes, entryBundleBytes: base64(entryBundleBase64),
    levelZeroTileBytes: base64(levelZeroTileBase64)},
  {origin, keyName, keyIdHex, publicKeyRawHex,
    ...(own && {signatureScheme: log, at: vector.verificationTime}),
    previousCheckpointNoteBytes: previousNote ? Buffer.from(previousNote, 'utf8') :
      base64(previousCheckpointBase64), ...policy});
  return {previousSize, currentSize, index};
}
function proofArtifacts({change, fillArtifactToBytes}) {
  const value = {...JSON.parse(base64(logVector.proofArtifactBase64).toString('utf8')), ...change};
  if (fillArtifactToBytes) {
    // Base64 grows by four characters, and the digits of the index supply the rest.
    const missing = fillArtifactToBytes - JSON.stringify({...value, entryBundleBase64: ''}).length;
    value.entryIndex = 2 * 10 ** (missing % 4);
    value.entryBundleBase64 = 'A'.repeat(missing - missing % 4);
  }
  const bytes = Buffer.from(JSON.stringify(value), 'utf8');
  if (fillArtifactToBytes) assert.equal(bytes.length, fillArtifactToBytes);
  const restored = restoreSyntheticLogProofArtifact(bytes);
  assert.equal(restored.entryIndex, value.entryIndex);
  assert.deepEqual(restored.entryBundleBytes, base64(value.entryBundleBase64));
}

const requireAll = {requireAttestation: true, requireUserPresence: true,
  requireUserVerification: true, requireAssociatedWebAuthnResult: true};
const run = {
  checkpoints: item => {
    const result = checkpoints(item);
    return item.expected ? result : assert.deepEqual(result, {previousSize: 3, currentSize: 5, index: 2});
  },
  proofArtifacts,
  outerRecords: ({text}) => ({compactJwsHex: restoreSyntheticOuterEvidence(Buffer.from(text, 'utf8'))
    .compactJwsBytes().toString('hex')}),
  cbor: item => item.call === 'request' ?
    decodeSyntheticSignRequest(hex(item)).keyHandleBytes().toString('hex') :
    decodeSyntheticSignResponse(hex(item), 'previewSign5').supportList(),
  supportLists: ({list}) => decodeDraftSupportList(list).pairs,
  conditionalArgs: ({alg}) => assert.equal(classifyConditionalCoseArgs({keyHandleVerified: true,
    trustedChosenAlg: alg, decoderFinding: {kind: 'map', alg}}), 'ARGS_ALG_STAGE_PASSED'),
  attestationGate: ({input}) => historicalPscpChildFormatGate(input),
  operations({facts, expected}) {
    const result = inspectSyntheticOperation(JSON.parse(operationBytes), requireAll, facts);
    assert.equal(result.policySatisfied, expected.length === 0);
    return result.unmetEvidence;
  },
  tokens({token}) {
    const bytes = base64(token.tokenDerBase64);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), token.tokenDerSha256);
    const {genTime, accuracyMicros} = checkFixedToken(bytes, operationBytes,
      base64(vector.tokenTrustAnchorDerBase64));
    return {genTime, accuracyMicros: Number(accuracyMicros)};
  },
  derLengths(item) {
    const [element, ...rest] = elements(hex(item));
    assert.equal(rest.length, 0);
    assert.equal(element.content.length, item.thenBytes01);
  },
};

for (const [group, call] of Object.entries(run))
  test(`input limits: ${group}`, async context => {
    for (const item of vector[group])
      await context.test(item.id, () => {
        assert.notEqual(item.ninthSnapshot, item.result);
        if (item.result === 'accepted')
          return assert.deepEqual(call(item), item.expected);
        assert.equal(item.result, 'refused');
        assert(Object.hasOwn(vector.rules, item.rule), item.rule);
        // Node adds the compared values below the first line of some messages.
        assert.throws(() => call(item), error => {
          assert.equal(error.message.split('\n')[0], messages[item.rule]);
          return true;
        });
      });
  });
