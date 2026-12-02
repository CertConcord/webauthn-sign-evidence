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
const spkiBoundary = json('vectors/optional-jws-spki-boundary.json');
const jws = json('vectors/optional-jws.json');
const jwsSignatureAdmission = json('vectors/optional-jws-signature-admission.json');
assert.equal(jwsSignatureAdmission.exactHex, jws.signatureHex);
assert.equal(jwsSignatureAdmission.sourceCompactSha256, jws.compactSha256);
assert.deepEqual(['shortHex', 'exactHex', 'longHex'].map(field =>
  jwsSignatureAdmission[field].length), [126, 128, 130]);
assert.equal(jwsSignatureAdmission.shortHex,
  jwsSignatureAdmission.exactHex.slice(0, -2));
assert.equal(jwsSignatureAdmission.longHex,
  jwsSignatureAdmission.exactHex + '00');
assert.match(jwsSignatureAdmission.sameWidthInvalidHex, /^[a-f0-9]{128}$/);
assert.notEqual(jwsSignatureAdmission.sameWidthInvalidHex,
  jwsSignatureAdmission.exactHex);
assert.equal(jwsSignatureAdmission.oversizedOctetHex, 'ab');
assert.equal(jwsSignatureAdmission.oversizedRepeatCount, 100000);
assert.match(jwsSignatureAdmission.oversizedSha256, /^[a-f0-9]{64}$/);
assert.equal(spkiBoundary.canonicalSpkiDerHex, jws.publicKeySpkiDerHex);
assert.equal(spkiBoundary.canonicalCompactSha256, jws.compactSha256);
assert.equal(spkiBoundary.rejected.length, 7);
assert.equal(new Set(spkiBoundary.rejected.map(item => item.id)).size, 7);
for (const item of spkiBoundary.rejected) {
  assert.match(item.spkiDerHex, /^(?:[a-f0-9]{2})+$/);
  assert.notEqual(item.spkiDerHex, spkiBoundary.canonicalSpkiDerHex);
}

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
