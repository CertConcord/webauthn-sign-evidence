import assert from 'node:assert/strict';
import {readFileSync, readdirSync} from 'node:fs';
import {dirname, join, resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const json = path => JSON.parse(readFileSync(join(root, path), 'utf8'));
const draft = json('draft.json');
assert.equal(draft.stable, false);
assert.equal(draft.w3cExtensionAdopted, false);
assert.equal(draft.authenticatorImplementationDemonstrated, false);
assert.equal(json('package.json').private, true);
assert.equal(json('package.json').version,
  `0.1.0-draft.${Number(draft.edition.replace(/^draft-/, ''))}`);

const cases = json('cases.json').cases;
assert.equal(new Set(cases.map(item => item.id)).size, cases.length);
for (const source of json('sources.json').sources) {
  assert(source.url.startsWith('https://github.com/'));
  if (source.sha256) {
    assert.match(source.sha256, /^[a-f0-9]{64}$/);
    assert.match(source.commit, /^[a-f0-9]{40}$/);
    assert(Number.isSafeInteger(source.bytes) && source.bytes > 0);
  }
}
const relatedIetfDrafts = json('sources.json').relatedIetfDrafts;
assert.deepEqual(relatedIetfDrafts.map(item => item.id), [
  'citedCoseTwoPartyIndividual01', 'coseSplitSigningWg01Comparison',
  'coseSplitSigningWg02Comparison',
]);
for (const source of relatedIetfDrafts) {
  assert.match(source.url, /^https:\/\/www\.ietf\.org\/archive\/id\/draft-[a-z0-9-]+-(?:01|02)\.txt$/);
  assert.match(source.sha256, /^[a-f0-9]{64}$/);
  assert(Number.isSafeInteger(source.bytes) && source.bytes > 0);
  assert.equal(typeof source.role, 'string');
}
for (const source of json('sources.json').timestampRfcs) {
  assert.equal(source.url, `https://www.rfc-editor.org/rfc/${source.id}.txt`);
  assert.match(source.sha256, /^[a-f0-9]{64}$/);
  assert(Number.isSafeInteger(source.bytes) && source.bytes > 0);
  assert.equal(typeof source.role, 'string');
}
const coverage = json('vectors/timestamp-coverage.json');
assert.equal(coverage.genTimeIsSynthetic, true);
assert.match(coverage.tokensGeneratedOn, /^\d{4}-\d\d-\d\d$/);
assert.deepEqual(Object.keys(coverage.tokens),
  ['beforeDeadline', 'atDeadline', 'afterDeadline', 'otherSignature']);
for (const item of Object.values(coverage.tokens)) {
  assert.match(item.tokenDerSha256, /^[a-f0-9]{64}$/);
  assert.match(item.tokenDerBase64, /^[A-Za-z0-9+/]+={0,2}$/);
}
const logCoverage = json('vectors/log-checkpoint-coverage.json');
assert.equal(logCoverage.genTimeIsSynthetic, true);
assert.equal(new Set(logCoverage.cases.map(item => item.id)).size, 12);
for (const item of logCoverage.cases)
  assert(item.tokens.every(name => Object.hasOwn(logCoverage.tokens, name)), item.id);
for (const item of Object.values(logCoverage.tokens)) {
  assert(Object.hasOwn(logCoverage.covered, item.covered));
  assert.match(item.tokenDerSha256, /^[a-f0-9]{64}$/);
  assert.match(item.tokenDerBase64, /^[A-Za-z0-9+/]+={0,2}$/);
}
const renewal = json('vectors/first-token-renewal.json');
assert.equal(renewal.issuedByTsa, false);
assert.deepEqual(renewal.syntheticGenTimes, ['renewalAtDeadline']);
assert.equal(new Set(renewal.cases.map(item => item.id)).size, 9);
for (const item of Object.values(renewal.tokens)) {
  assert(Object.hasOwn(renewal.covered, item.covered));
  assert.match(item.tokenDerSha256, /^[a-f0-9]{64}$/);
  assert.match(item.tokenDerBase64, /^[A-Za-z0-9+/]+={0,2}$/);
}
const accuracy = json('vectors/timestamp-accuracy.json');
assert.equal(accuracy.issuedByTsa, false);
assert.equal(accuracy.genTimeIsSynthetic, true);
assert.equal(new Set([...accuracy.cases, ...accuracy.refused].map(item => item.id)).size, 19);
for (const {token} of [...accuracy.cases, ...accuracy.refused]) {
  assert(Object.hasOwn(accuracy.covered, token.covered));
  assert.match(token.tokenDerBase64, /^[A-Za-z0-9+/]+={0,2}$/);
}
const tokenForm = json('vectors/timestamp-token-form.json');
assert.equal(tokenForm.issuedByTsa, false);
assert.equal(tokenForm.genTimeIsSynthetic, true);
assert.deepEqual([tokenForm.read, tokenForm.refused, tokenForm.refusedAnchors].map(list =>
  new Set(list.map(item => item.id)).size), [2, 22, 2]);
for (const token of [...tokenForm.read, ...tokenForm.refused].map(item => item.token)
  .concat(Object.values(tokenForm.renewals), tokenForm.changedSignatureLine)) {
  assert(Object.hasOwn(tokenForm.covered, token.covered));
  assert.match(token.tokenDerBase64, /^[A-Za-z0-9+/]+={0,2}$/);
}
const transition = json('vectors/log-signature-transition.json');
assert.equal(transition.privateKeysPublic, true);
assert.equal(new Set(transition.cases.map(item => item.id)).size, 8);
for (const item of transition.cases)
  for (const name of [item.five, item.seven])
    assert.match(transition.notes[name], /^[A-Za-z0-9+/]+={0,2}$/);
const equalSize = json('vectors/log-equal-size-checkpoint.json');
assert.equal(equalSize.privateKeysPublic, true);
assert.equal(new Set(equalSize.cases.map(item => item.id)).size, 10);
for (const item of equalSize.cases)
  for (const name of [item.accepted, item.proof])
    assert(Object.hasOwn(name.startsWith('transition:') ? transition.notes : equalSize.notes,
      name.replace('transition:', '')), name);
const largerTree = json('vectors/log-larger-tree.json');
assert.equal(largerTree.privateKeysPublic, true);
assert.equal(new Set([...largerTree.accepted, ...largerTree.rejected].map(item => item.id)).size, 18);
for (const item of largerTree.accepted)
  for (const name of [item.previous, item.current])
    assert(Object.hasOwn(name.startsWith('transition:') ? transition.notes : largerTree.notes,
      name.replace('transition:', '')), name);
const olderProof = json('vectors/log-older-proof.json');
assert.equal(olderProof.privateKeysPublic, true);
assert.equal(new Set([...olderProof.accepted, ...olderProof.rejected].map(item => item.id)).size, 21);
for (const item of [...olderProof.accepted, ...olderProof.rejected])
  assert(Object.hasOwn(olderProof.paths, item.path), item.id);
const argsFraming = json('vectors/source-v6-args-framing.json');
assert.equal(argsFraming.source.citedCoseIndividual01Sha256,
  relatedIetfDrafts[0].sha256);
assert.equal(argsFraming.source.laterCoseWg01Sha256,
  relatedIetfDrafts[1].sha256);
const conditionalArgs = json('vectors/source-v6-cose-args-conditional.json');
assert.equal(conditionalArgs.source.citedCoseIndividual01Sha256,
  relatedIetfDrafts[0].sha256);
assert.equal(conditionalArgs.source.comparisonCoseWg02Sha256,
  relatedIetfDrafts[2].sha256);
assert.equal(conditionalArgs.cases.length, 6);
for (const item of conditionalArgs.cases) {
  assert.match(item.outerHex, /^(?:[a-f0-9]{2})+$/);
  assert.match(item.outerSha256, /^[a-f0-9]{64}$/);
  if (item.argsContentHex !== null)
    assert.match(item.argsContentHex, /^(?:[a-f0-9]{2})+$/);
  if (item.argsContentSha256 !== null)
    assert.match(item.argsContentSha256, /^[a-f0-9]{64}$/);
}
const precopy = json('vectors/source-v6-cbor-precopy.json');
assert.equal(precopy.maxRequestBytes, 1 + 3 * (1 + 3 + precopy.fieldContentBytes) + 2);
assert.equal(precopy.overLimitBytes, precopy.maxRequestBytes + 1);
for (const digest of [precopy.maxRequestSha256, precopy.overLimitSha256])
  assert.match(digest, /^[a-f0-9]{64}$/);

const vector = json('vectors/direct-input.json');
for (const field of ['tbsHex', 'tbsSha256', 'signatureHex', 'publicKeySpkiDerHex',
  'wrongPublicKeySpkiDerHex', 'changedTbsHex', 'prehashedTbsHex'])
  assert.match(vector[field], /^(?:[a-f0-9]{2})+$/, field);

const evidence = json('vectors/operation-evidence.json');
assert(json('sources.json').sources.some(source => source.id === evidence.selectedDraft));
for (const field of [evidence.keyGeneration.credentialIdHex,
  evidence.keyGeneration.keyHandleHex, evidence.keyGeneration.cosePublicKeyHex,
  evidence.signingOperation.tbsHex, evidence.signingOperation.signatureHex])
  assert.match(field, /^(?:[a-f0-9]{2})+$/);
assert.equal(evidence.keyGeneration.attestation.status, 'unavailable');
assert.equal(evidence.signingOperation.associatedWebAuthnResult.status, 'unavailable');
const assertion = json('vectors/assertion-shape.json');
for (const field of ['challengeHex', 'authenticatorDataHex', 'clientDataJSONHex',
  'assertionInputSha256', 'credentialPublicKeySpkiDerHex', 'assertionSignatureHex'])
  assert.match(assertion[field], /^(?:[a-f0-9]{2})+$/, field);
const keyBoundary = json('vectors/ed25519-public-key-boundary.json');
assert.equal(keyBoundary.smallOrderPoints.length, 8);
assert.equal(keyBoundary.anyInputSignature.identityEncodingsHex.length, 3);
for (const hex of [...keyBoundary.smallOrderPoints, ...keyBoundary.nonCanonicalEncodings,
  ...keyBoundary.notOnCurve].map(item => item.publicKeyHex)
  .concat(keyBoundary.anyInputSignature.identityEncodingsHex))
  assert.match(hex, /^[a-f0-9]{64}$/);
assert.match(keyBoundary.anyInputSignature.signatureHex, /^[a-f0-9]{128}$/);
const keyAdmission = json('vectors/ed25519-key-admission.json');
const operation = json('vectors/operation-evidence.json');
assert.equal(keyAdmission.rawKey.exactHex,
  operation.keyGeneration.cosePublicKeyHex.slice(-64));
assert.equal(keyAdmission.syntheticCoseKey.exactHex,
  operation.keyGeneration.cosePublicKeyHex);
assert.deepEqual(['shortHex', 'exactHex', 'longHex'].map(field =>
  keyAdmission.rawKey[field].length), [62, 64, 66]);
assert.equal(keyAdmission.rawKey.shortHex,
  keyAdmission.rawKey.exactHex.slice(0, -2));
assert.equal(keyAdmission.rawKey.longHex,
  keyAdmission.rawKey.exactHex + '00');
assert.deepEqual(['shortHex', 'exactHex', 'longHex'].map(field =>
  keyAdmission.syntheticCoseKey[field].length), [82, 84, 86]);
assert.equal(keyAdmission.syntheticCoseKey.shortHex,
  keyAdmission.syntheticCoseKey.exactHex.slice(0, -2));
assert.equal(keyAdmission.syntheticCoseKey.longHex,
  keyAdmission.syntheticCoseKey.exactHex + '00');
assert.match(keyAdmission.syntheticCoseKey.nonLowercaseHex, /^[A-Fa-f0-9]{84}$/);
assert.equal(keyAdmission.syntheticCoseKey.nonLowercaseHex.toLowerCase(),
  keyAdmission.syntheticCoseKey.exactHex);
assert.notEqual(keyAdmission.syntheticCoseKey.nonLowercaseHex,
  keyAdmission.syntheticCoseKey.exactHex);
assert.equal(keyAdmission.oversizedHex.octetHex, 'ab');
assert.equal(keyAdmission.oversizedHex.repeatCount, 100000);
assert.match(keyAdmission.oversizedHex.sha256, /^[a-f0-9]{64}$/);
assert.equal(keyAdmission.syntheticSignature.exactHex,
  operation.signingOperation.signatureHex);
assert.deepEqual(['shortHex', 'exactHex', 'longHex'].map(field =>
  keyAdmission.syntheticSignature[field].length), [126, 128, 130]);
assert.equal(keyAdmission.syntheticSignature.shortHex,
  keyAdmission.syntheticSignature.exactHex.slice(0, -2));
assert.equal(keyAdmission.syntheticSignature.longHex,
  keyAdmission.syntheticSignature.exactHex + '00');
assert.match(keyAdmission.syntheticSignature.sameWidthInvalidHex, /^[a-f0-9]{128}$/);
assert.notEqual(keyAdmission.syntheticSignature.sameWidthInvalidHex,
  keyAdmission.syntheticSignature.exactHex);

const mlDsaLog = json('vectors/log-ml-dsa-87-checkpoint.json');
assert.equal(mlDsaLog.privateKeysPublic, true);
assert.equal(mlDsaLog.keyName, mlDsaLog.origin);
assert.equal(mlDsaLog.signatureTypeHex,
  'ff' + Buffer.from('certconcord/tlog-ml-dsa-87/v1', 'ascii').toString('hex'));
assert.match(mlDsaLog.publicKeyRawHex, /^[a-f0-9]{5184}$/);
assert.match(mlDsaLog.keyIdHex, /^[a-f0-9]{8}$/);
assert(Number.isSafeInteger(mlDsaLog.at) && mlDsaLog.at > 0);
assert.equal(mlDsaLog.maxFutureSkewDefault, 30);
assert.equal(mlDsaLog.tlogKeyIdCrossCheck.keyIdHex, 'b17d2cf0');
for (const field of ['previousCheckpointBase64', 'currentCheckpointBase64',
  'edgeFutureCheckpointBase64', 'futureCheckpointBase64', 'zeroTimestampCheckpointBase64',
  'ed25519OnlyCheckpointBase64'])
  assert.match(mlDsaLog[field], /^[A-Za-z0-9+/]+={0,2}$/, field);

const rejections = json('vectors/log-ml-dsa-87-checkpoint-rejections.json');
assert.equal(rejections.privateKeysPublic, true);
assert.equal(rejections.mergedVector, 'log-ml-dsa-87-checkpoint.json');
assert.match(rejections.otherMlDsa87PublicKeyRawHex, /^[a-f0-9]{5184}$/);
assert.match(rejections.mlDsa44PublicKeyRawHex, /^[a-f0-9]{2624}$/);
for (const note of Object.values(rejections.notes))
  assert.match(note.noteBase64, /^[A-Za-z0-9+/]+={0,2}$/);
assert.equal(new Set(rejections.cases.map(item => item.id)).size, rejections.cases.length);
assert.deepEqual(['accept', 'reject'].map(result =>
  rejections.cases.filter(item => item.expected.result === result).length), [6, 15]);

function walk(directory = '') {
  for (const entry of readdirSync(join(root, directory), {withFileTypes: true})) {
    if (entry.name === 'node_modules' || entry.name === '.runtime' || entry.name === '.git') continue;
    const path = join(directory, entry.name);
    if (entry.isDirectory()) walk(path);
    else {
      const value = readFileSync(join(root, path), 'utf8');
      assert(!/-----BEGIN (?:RSA |EC )?PRIVATE KEY-----/.test(value), path);
      assert(!/github_pat_[A-Za-z0-9_]{40,}|gh[pousr]_[A-Za-z0-9]{30,}/.test(value), path);
    }
  }
}
walk();
console.log('Draft source pins, synthetic vectors and publication content verified');
