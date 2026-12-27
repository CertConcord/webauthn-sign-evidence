import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {ed25519PublicKey, ed25519SpkiPublicKey} from './ed25519-public-key.mjs';
import {inspectSyntheticOperation} from './evidence.mjs';
import {checkFixedToken} from './fixed-timestamp-token.mjs';
import {restoreSyntheticLaterTimestampRecord, freezeSyntheticLaterTimestampTarget} from
  './later-timestamp.mjs';
import {restoreSyntheticLogProofArtifact, syntheticJwsLogEntry, verifySyntheticOlderLogProof,
  verifySyntheticTiledLogProof} from './log-proof.mjs';
import {restoreSyntheticOuterEvidence} from './outer-evidence.mjs';
import {decodeSyntheticSignRequest, decodeSyntheticSignResponse,
  extractSyntheticSignRequestFraming} from './source-v6-cbor-boundary.mjs';
import {classifyConditionalCoseArgs, classifyConditionalCoseArgsParameters} from
  './source-v6-cose-args-conditional.mjs';
import {chooseDraftChildAttestationFormat, chooseDraftSigningAlgorithm,
  decodeDraftSupportList} from './source-v6-model.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('input-form-rejections.json');
const sizes = load('log-checkpoint-size-digits.json');
const mlDsa = load('log-ml-dsa-87-checkpoint.json');
const logVector = load('log-proof.json');
const edPolicy = load('log-test-policy.json');
const operationBytes = readFileSync(new URL('../vectors/operation-evidence.json', import.meta.url));
const operation = JSON.parse(operationBytes);
const jws = Buffer.from(load('optional-jws.json').compactAscii, 'ascii');
const base64 = value => Buffer.from(value, 'base64');
const hex = value => Buffer.from(value, 'hex');

// The message of each rule in this implementation. The messages are not an interface.
const messages = {
  'algorithm-list': 'parent algorithms must be a nonempty signed 32-bit algorithm array',
  'algorithm-list-children': 'child algorithms must be a nonempty signed 32-bit algorithm array',
  'artifact-form': 'Noncanonical synthetic log proof artifact',
  'attestation-format': 'Child attestation choice requires format and self-attestation finding',
  'byte-string-content': 'Truncated CBOR byte-string content',
  'byte-string-length': 'Truncated CBOR byte-string length',
  'byte-string-type': 'Expected a definite CBOR byte string',
  'child-index': 'child matrix index is out of range',
  'control-character': 'Checkpoint contains a forbidden control character',
  'cose-key': 'Unexpected synthetic COSE_Key shape',
  'decoder-finding': 'A supplied decoder finding is required',
  'ed25519-key-hex': 'trusted log public key must be a 32-byte lowercase hex hash',
  'ed25519-spki': 'key must be exact Ed25519 SPKI DER',
  'entry-index': 'Log entry index is outside the signed tree',
  'entry-length-field': 'Truncated entry length',
  'finding-kind': 'Unknown supplied decoder finding',
  'finding-without-alg': 'Non-map finding cannot carry alg',
  'framing-end': 'Trailing or duplicate synthetic extension map fields',
  'jws-ascii': 'Complete compact JWS must be nonempty ASCII bytes',
  'key-id-hex': 'Trusted log key ID must be four lowercase hex bytes',
  'later-field': 'Truncated later outer field',
  'later-length-field': 'Truncated later outer field length',
  'later-request-first': 'Later response requires a retained request',
  'later-snapshot': 'Frozen outer snapshot is required',
  'map-size': 'Unexpected synthetic extension map size',
  'matrix-range': 'matrix range exceeds algorithm list',
  'ml-dsa-87-key-hex': 'Trusted ML-DSA-87 log key must be 2592 raw bytes in lowercase hex',
  'node-hex': 'inclusion node 0 must be a 32-byte lowercase hex hash',
  'note-base64': 'checkpoint must be canonical base64',
  'note-end': 'Malformed signed note',
  'octet-hex': 'Expected nonempty lowercase octet hex',
  'operation-algorithm': 'Only the synthetic Ed25519 fixture is selected',
  'origin-length': 'cosigner name must be 1 to 255 bytes',
  'outer-base64': 'compact JWS requires canonical base64 bytes',
  'outer-shape': 'Unexpected synthetic outer record shape',
  'outer-string': 'Expected JSON string',
  'outer-syntax': 'Unexpected outer record syntax',
  'outer-trailing': 'Trailing outer record content',
  'outer-value': 'Unexpected outer record value',
  'parameter-policy': 'An algorithm-matched parameter policy is required',
  'parent-index': 'parent matrix index is out of range',
  'path-array': 'Inclusion path must be an array',
  'policy-boolean': 'Verifier policy requires boolean requireUserPresence',
  'proof-and-policy': 'Proof and independent log policy are required',
  'root-base64': 'checkpoint root must be canonical base64',
  'root-length': 'Checkpoint root must be 32 bytes',
  'signature-base64': 'note signature must be canonical base64',
  'signature-count': 'Unexpected number of note signatures',
  'signature-key-id': 'Short note signature',
  'signature-line': 'Malformed signed-note signature line',
  'size-decimal': 'Noncanonical checkpoint size',
  'size-range': 'Checkpoint size must be a positive safe integer',
  'support-argument': 'Unsupported or truncated CBOR argument',
  'support-array': 'Unsupported support array depth or length',
  'support-canonical': 'Noncanonical or unsafe CBOR argument',
  'support-complete': 'Expected one complete support array',
  'support-item': 'Truncated support value',
  'support-list': 'supportList must be a nonempty array',
  'support-negative': 'Unsafe negative CBOR integer',
  'support-request': 'Sign support request must be true',
  'support-type': 'Unsupported support CBOR type',
  'text-lines': 'Malformed checkpoint text',
  'token-attribute-tag': 'DER structure',
  'token-content-info-tag': 'DER structure',
  'token-unsigned-attributes': 'DER structure',
  'token-tag-form': 'DER tag form',
  'trusted-signature': 'Invalid trusted checkpoint signature',
  'verifier-policy': 'Verifier policy is required',
};
const labelMessage = name => `${name} must be distinct integer additional labels`;
const refuses = (run, rule) => assert.throws(run, {message: messages[rule] ?? rule});

function policy(log, change = {}) {
  const own = log === 'ml-dsa-87';
  const {origin, keyName, keyIdHex, publicKeyRawHex} = own ? mlDsa : edPolicy;
  return {origin, keyName, keyIdHex, publicKeyRawHex,
    ...(own && {signatureScheme: log, at: mlDsa.at}),
    previousCheckpointNoteBytes: base64((own ? mlDsa : edPolicy).previousCheckpointBase64),
    acceptedCheckpointNoteBytes: base64(own ? mlDsa.currentCheckpointBase64 :
      logVector.proof.checkpointNoteBase64), ...change};
}
function proof(log, {entryBundleBase64 = logVector.proof.entryBundleBase64, ...change} = {}) {
  const {entryIndex, inclusionPathHex, consistencyPathHex, levelZeroTileBase64,
    checkpointNoteBase64} = logVector.proof;
  return {entryIndex, inclusionPathHex, consistencyPathHex,
    levelZeroTileBytes: base64(levelZeroTileBase64), entryBundleBytes: base64(entryBundleBase64),
    checkpointNoteBytes: base64(log === 'ml-dsa-87' ? mlDsa.currentCheckpointBase64 :
      checkpointNoteBase64), ...change};
}
const verifyLog = (given, trust) => verifySyntheticTiledLogProof(jws, given, trust);
const note = value => Buffer.from(value.replaceAll(/\{(note:)?(\w+)\}/g, (_, whole, name) =>
  whole ? base64(logVector.proof.checkpointNoteBase64).toString('utf8') :
    vector.signatureLines[name]), 'utf8');

const allFacts = {requireAttestation: true, requireUserPresence: true,
  requireUserVerification: true, requireAssociatedWebAuthnResult: true};
const labelPolicy = {algorithm: -7, requiredAdditionalLabels: [], applicableAdditionalLabels: []};
const parameters = (labels, more = {}) => classifyConditionalCoseArgsParameters({
  keyHandleVerified: true, trustedChosenAlg: -7,
  decoderFinding: {kind: 'map', alg: -7, additionalParameterLabels: labels},
  parameterPolicy: labelPolicy, ...more});

const run = {
  checkpointNotes: ({log = 'ml-dsa-87', note: value, policy: change, previousNote}) =>
    verifyLog(proof(log, {checkpointNoteBytes: note(value)}), policy(log, {...change,
      ...(previousNote && {previousCheckpointNoteBytes: note(previousNote)})})),
  logInputs({log, call, proof: proofChange, policy: policyChange}) {
    const whole = value => value === null || typeof value === 'string';
    const given = whole(proofChange) ? proofChange : proof(log, proofChange);
    const trust = whole(policyChange) ? policyChange : policy(log, policyChange);
    return call === 'older' ? verifySyntheticOlderLogProof(jws, given,
      logVector.proof.consistencyPathHex, trust) : verifyLog(given, trust);
  },
  entries: item => syntheticJwsLogEntry(hex(item.hex)),
  proofArtifacts({change, text}) {
    const value = JSON.parse(base64(logVector.proofArtifactBase64).toString('utf8'));
    return restoreSyntheticLogProofArtifact(Buffer.from(
      text ?? JSON.stringify({...value, ...change}), 'utf8'));
  },
  outerRecords: ({text}) => restoreSyntheticOuterEvidence(Buffer.from(text, 'utf8')),
  laterRecords: item => restoreSyntheticLaterTimestampRecord(base64(item.base64)),
  cbor: ({call, hex: value}) => ({
    request: decodeSyntheticSignRequest, framing: extractSyntheticSignRequestFraming,
    response: bytes => decodeSyntheticSignResponse(bytes, 'previewSign5'),
  })[call](hex(value)),
  supportLists: ({list}) => decodeDraftSupportList(list),
  attestationFormats: ({format}) => chooseDraftChildAttestationFormat(
    {preferredFormat: format, wouldSelfAttest: false}),
  conditionalArgs: ({finding, applicable, parameterPolicy}) =>
    applicable === undefined && parameterPolicy === undefined ?
      classifyConditionalCoseArgs({keyHandleVerified: true, trustedChosenAlg: -7,
        decoderFinding: finding}) :
      classifyConditionalCoseArgsParameters({keyHandleVerified: true, trustedChosenAlg: -7,
        decoderFinding: finding, parameterPolicy: parameterPolicy === undefined ?
          {...labelPolicy, applicableAdditionalLabels: applicable} : parameterPolicy}),
  operations({path, value, policy: whole, policyChange}) {
    const record = structuredClone(operation);
    if (path) record[path[0]][path[1]] = value;
    return inspectSyntheticOperation(record,
      whole === undefined ? {...allFacts, ...policyChange} : whole);
  },
  spkiKeys: item => ed25519SpkiPublicKey(hex(item.hex), 'key'),
  tokens({token}) {
    const bytes = base64(token.tokenDerBase64);
    assert.equal(createHash('sha256').update(bytes).digest('hex'), token.tokenDerSha256);
    return checkFixedToken(bytes, operationBytes, base64(vector.tokenTrustAnchorDerBase64));
  },
};

test('a checkpoint size with too many digits is refused for its range', async context => {
  const stored = base64(logVector.proof.checkpointNoteBase64).toString('utf8').split('\n');
  for (const {id, digit, count, error} of sizes.cases)
    await context.test(id, () => {
      const changed = [stored[0], digit.repeat(count), ...stored.slice(2)].join('\n');
      assert.throws(() => verifyLog(proof('ed25519-external', {checkpointNoteBytes: Buffer.from(changed, 'utf8')}),
        policy('ed25519-external')), {message: error});
    });
});

for (const [group, call] of Object.entries(run))
  test(`input form: ${group}`, async context => {
    assert(vector[group].some(item => item.result === 'accepted') || group === 'logInputs');
    for (const item of vector[group])
      await context.test(item.id, () => {
        assert.notEqual(item.ninthSnapshot, item.result);
        if (item.result === 'accepted') return void call(item);
        assert.equal(item.result, 'refused');
        assert(Object.hasOwn(vector.rules, item.rule), item.rule);
        const message = item.rule === 'labels' ? labelMessage('applicable labels') :
          messages[item.rule];
        assert.equal(typeof message, 'string', item.rule);
        // Node adds the compared values below the first line of some messages.
        assert.throws(() => call(item), error => {
          assert.equal(error.message.split('\n')[0], message);
          return true;
        });
      });
  });

test('the unchanged log inputs verify under both policies', () => {
  for (const log of ['ml-dsa-87', 'ed25519-external'])
    assert.equal(verifyLog(proof(log), policy(log)).currentSize, 5);
});

// The inputs below have no JSON form.
test('a String object does not stand for a string', () => {
  for (const [log, rule] of [['ml-dsa-87', 'ml-dsa-87-key-hex'], ['ed25519-external', 'ed25519-key-hex']]) {
    const {keyIdHex, publicKeyRawHex} = policy(log);
    refuses(() => verifyLog(proof(log), policy(log, {keyIdHex: new String(keyIdHex)})), 'key-id-hex');
    refuses(() => verifyLog(proof(log),
      policy(log, {publicKeyRawHex: new String(publicKeyRawHex)})), rule);
  }
  const [first, ...rest] = logVector.proof.inclusionPathHex;
  refuses(() => verifyLog(proof('ml-dsa-87', {inclusionPathHex: [new String(first), ...rest]}),
    policy('ml-dsa-87')), 'node-hex');
});

test('a function or an array with the expected names does not stand for an object', () => {
  const named = (target, value) => Object.assign(target, value);
  const log = 'ml-dsa-87';
  refuses(() => verifyLog(named(() => {}, proof(log)), policy(log)), 'proof-and-policy');
  refuses(() => verifyLog(proof(log), named(() => {}, policy(log))), 'proof-and-policy');
  refuses(() => inspectSyntheticOperation(operation, named([], allFacts)), 'verifier-policy');
  const finding = {kind: 'omitted'};
  for (const target of [[], () => {}]) {
    refuses(() => classifyConditionalCoseArgs({keyHandleVerified: true, trustedChosenAlg: -7,
      decoderFinding: named(target, finding)}), 'decoder-finding');
    refuses(() => parameters([], {parameterPolicy: named(target, labelPolicy)}), 'parameter-policy');
  }
  const support = decodeDraftSupportList([[-7]]);
  refuses(() => chooseDraftSigningAlgorithm(-7,
    named(new Set([-7]), {length: 1, some: () => false}), support),
  'candidate algorithms must be a nonempty signed 32-bit algorithm array');
});

test('a policy name must be an own property', () => {
  refuses(() => inspectSyntheticOperation(operation, Object.create(allFacts)),
    'Verifier policy requires boolean requireAttestation');
});

test('negative zero and a false length are no labels', () => {
  const length = value => new Proxy([], {get: (target, name) =>
    name === 'length' ? value : Reflect.get(target, name)});
  for (const labels of [[-0], length(-1), length(NaN)])
    refuses(() => parameters(labels), labelMessage('decoded labels'));
});

test('a later request must not be empty', () => {
  const snapshot = base64(load('later-timestamp.json').frozenOuterSnapshotBase64);
  refuses(() => freezeSyntheticLaterTimestampTarget(snapshot).withLaterRequestDer(Buffer.alloc(0)),
    'later timestamp request must be nonempty native bytes');
});

// Buffer.alloc runs between the length check and the copy, so it can shrink the source there.
test('a key or a proof artifact that shrinks before its copy is refused', () => {
  const shrinking = (bytes, call) => {
    const backing = new ArrayBuffer(bytes.length, {maxByteLength: bytes.length});
    const view = new Uint8Array(backing);
    view.set(bytes);
    const {alloc} = Buffer;
    Buffer.alloc = size => {
      Buffer.alloc = alloc;
      backing.resize(bytes.length - 1);
      return alloc(size);
    };
    try {
      return call(view);
    } finally {
      Buffer.alloc = alloc;
    }
  };
  const spki = hex(vector.spkiKeys[0].hex);
  for (const [bytes, call, name] of [
    [spki.subarray(12), view => ed25519PublicKey(view, 'key'), 'key'],
    [spki, view => ed25519SpkiPublicKey(view, 'key'), 'key'],
    [base64(logVector.proofArtifactBase64), restoreSyntheticLogProofArtifact, 'log proof artifact'],
  ])
    refuses(() => shrinking(bytes, call), `${name} changed during snapshot copy`);
});
