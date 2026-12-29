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
for (const source of [...json('sources.json').timestampRfcs, ...json('sources.json').joseRfcs]) {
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
const tokenFields = json('vectors/timestamp-token-fields.json');
assert.equal(tokenFields.issuedByTsa, false);
assert.equal(tokenFields.genTimeIsSynthetic, true);
assert.equal(new Set(tokenFields.tokens.map(item => item.id)).size, 14);
assert.deepEqual(tokenFields.tokens.filter(item => item.result !== 'refused').map(item => item.id),
  ['control']);
for (const {rule} of tokenFields.tokens.slice(1)) assert(Object.hasOwn(tokenFields.rules, rule));
const tokenValidity = json('vectors/timestamp-certificate-validity.json');
assert.equal(tokenValidity.issuedByTsa, false);
assert.equal(tokenValidity.genTimeIsSynthetic, true);
const validityTokens = [...tokenValidity.cases, ...tokenValidity.otherTokens];
assert.equal(new Set(validityTokens.map(item => item.id)).size, 25);
assert.deepEqual([...new Set(validityTokens.map(item => item.certificates))].sort(),
  Object.keys(tokenValidity.certificates).sort());
for (const {token} of validityTokens) {
  assert(Object.hasOwn(tokenValidity.covered, token.covered));
  assert.match(token.tokenDerBase64, /^[A-Za-z0-9+/]+={0,2}$/);
}
const tokenChain = json('vectors/timestamp-token-chain.json');
assert.equal(tokenChain.issuedByTsa, false);
assert.equal(tokenChain.timesAreSynthetic, true);
assert.equal(new Set(tokenChain.cases.map(item => item.id)).size, 43);
assert.deepEqual([...new Set(tokenChain.cases.map(item => item.expected))].sort(),
  ['counts', ...Object.keys(tokenChain.rules)].sort());
const chainOfThree = json('vectors/timestamp-token-chain-of-three.json');
assert.deepEqual([chainOfThree.issuedByTsa, chainOfThree.timesAreSynthetic], [false, true]);
assert.equal(new Set(chainOfThree.cases.map(item => item.id)).size, 19);
assert(chainOfThree.cases.every(({evidence}) => evidence.chain.length === 3));
const callerPairs = json('vectors/caller-rule-pairs.json');
assert.deepEqual([callerPairs.issuedByTsa, callerPairs.timesAreSynthetic], [false, true]);
assert.deepEqual([callerPairs.cases, callerPairs.runs].map(list => new Set(list.map(item => item.id)).size), [60, 30]);
for (const {count, results} of callerPairs.runs)
  assert.equal(Object.values(results).reduce((sum, number) => sum + number, 0), count);
const keyEndPairs = json('vectors/log-key-end-rule-pairs.json');
assert.deepEqual([keyEndPairs.issuedByTsa, keyEndPairs.timesAreSynthetic], [false, true]);
assert.deepEqual([keyEndPairs.cases, keyEndPairs.runs].map(list => new Set(list.map(item => item.id)).size), [46, 60]);
for (const {count, results} of keyEndPairs.runs)
  assert.equal(Object.values(results).reduce((sum, number) => sum + number, 0), count);
const recordForm = json('vectors/covered-record-form.json');
assert.equal(recordForm.issuedByTsa, false);
assert.equal(recordForm.genTimeIsSynthetic, true);
const formedRecords = [recordForm.operation, recordForm.renewal, recordForm.checkpoints];
assert.deepEqual(formedRecords.map(list => new Set(list.map(item => item.id)).size), [24, 10, 7]);
assert.deepEqual([...new Set(formedRecords.flat().flatMap(item => item.rule ?? []))].sort(),
  Object.keys(recordForm.rules).sort());
for (const {expected, rule} of formedRecords.flat())
  assert.equal(expected, rule ? 'covers-nothing' : 'covers');
const boundaries = json('vectors/record-reader-boundaries.json');
const boundaryGroups = [boundaries.records, boundaries.outer, boundaries.artifacts,
  boundaries.empty, boundaries.policies];
assert.deepEqual(boundaryGroups.map(list => new Set(list.map(item => item.id)).size), [58, 20, 19, 3, 28]);
assert.deepEqual([...new Set(boundaryGroups.flat().map(item => item.expected))].sort(),
  ['read', ...Object.keys(boundaries.rules)].sort());
for (const item of boundaryGroups.flat())
  assert(item.document === undefined || Object.hasOwn(boundaries.documents, item.document), item.id);
const recordBoundaries = json('vectors/record-form-boundaries.json');
assert.deepEqual([recordBoundaries.issuedByTsa, recordBoundaries.timesAreSynthetic], [false, true]);
const formGroups = [recordBoundaries.records, recordBoundaries.callers, recordBoundaries.outer, recordBoundaries.later];
assert.deepEqual(formGroups.map(list => new Set(list.map(item => item.id)).size), [40, 4, 24, 9]);
for (const rule of Object.keys(recordBoundaries.rules))
  assert(formGroups.flat().some(item => item.expected === rule), rule);
for (const [name, place] of Object.entries(recordBoundaries.documents))
  assert.deepEqual(place, boundaries.documents[name]);
const inputForm = json('vectors/input-form-rejections.json');
assert.equal(inputForm.privateKeysPublic, true);
const inputGroups = Object.values(inputForm).filter(Array.isArray);
for (const group of inputGroups)
  assert.equal(new Set(group.map(item => item.id)).size, group.length);
assert.deepEqual(['accepted', 'refused'].map(result =>
  inputGroups.flat().filter(item => item.result === result).length), [32, 173]);
assert.deepEqual([...new Set(inputGroups.flat().flatMap(item => item.rule ?? []))].sort(),
  Object.keys(inputForm.rules).sort());
const inputLimits = json('vectors/accepted-input-limits.json');
assert.deepEqual([inputLimits.privateKeysPublic, inputLimits.issuedByTsa, inputLimits.genTimeIsSynthetic],
  [true, false, true]);
const limitGroups = Object.values(inputLimits).filter(list => Array.isArray(list) && list[0].result);
for (const group of limitGroups)
  assert.equal(new Set(group.map(item => item.id)).size, group.length);
assert.deepEqual(['accepted', 'refused'].map(result =>
  limitGroups.flat().filter(item => item.result === result).length), [52, 16]);
assert.equal(limitGroups.flat().filter(item => item.ninthSnapshot).length, 2);
assert.deepEqual([...new Set(limitGroups.flat().flatMap(item => item.rule ?? []))].sort(),
  Object.keys(inputLimits.rules).sort());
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
const smallTrees = json('vectors/log-older-proof-small-trees.json');
assert.equal(smallTrees.privateKeysPublic, true);
assert.equal(new Set(smallTrees.cases.map(item => item.id)).size, 15);
assert.deepEqual([...new Set(smallTrees.cases.map(item => item.expected))].sort(),
  ['read', ...Object.keys(smallTrees.rules)].sort());
const artifactForms = json('vectors/log-proof-artifact-forms.json');
assert.equal(new Set(artifactForms.cases.map(item => item.id)).size, 38);
assert.deepEqual([...new Set(artifactForms.cases.map(item => item.expected))].sort(),
  ['verified', ...Object.keys(artifactForms.rules)].sort());
const keyChange = json('vectors/log-key-change.json');
assert.equal(keyChange.privateKeysPublic, true);
assert.equal(new Set(keyChange.cases.map(item => item.id)).size, 17);
assert.equal(keyChange.cases.filter(item => item.expected.change.result === 'accept').length, 7);
assert.deepEqual([...new Set(keyChange.cases.flatMap(({oldKey, newKey}) =>
  [oldKey.from, oldKey.to, newKey.from, newKey.to]))].sort(), Object.keys(keyChange.notes).sort());
const logTime = json('vectors/log-time-coverage.json');
assert.deepEqual([logTime.privateKeysPublic, logTime.timesAreSynthetic], [true, true]);
assert.equal(new Set([...logTime.cases, ...logTime.entries].map(item => item.id)).size, 24);
assert.equal(logTime.cases.filter(item => item.expected === 'counts').length, 3);
for (const {covered} of Object.values(logTime.proofs)) assert(Object.hasOwn(logTime.covered, covered));
const keyEnd = json('vectors/log-time-after-key-end.json');
assert.deepEqual([keyEnd.issuedByTsa, keyEnd.timesAreSynthetic], [false, true]);
assert.deepEqual([keyEnd.cases, keyEnd.stored].map(list => new Set(list.map(item => item.id)).size), [40, 8]);
assert.equal(keyEnd.cases.filter(item => item.expected === 'counts').length, 12);
for (const rule of Object.keys(keyEnd.rules))
  assert(keyEnd.cases.some(item => item.expected === rule));
const revokedTokens = json('vectors/timestamp-certificate-revoked.json');
assert.deepEqual([revokedTokens.issuedByTsa, revokedTokens.timesAreSynthetic], [false, true]);
assert.deepEqual([revokedTokens.chains, revokedTokens.firstToken, revokedTokens.checkpoints]
  .map(list => new Set(list.map(item => item.id)).size), [79, 23, 3]);
for (const rule of Object.keys(revokedTokens.rules))
  assert(revokedTokens.chains.some(item => item.expected === rule));
const revocationKeys = json('vectors/timestamp-revocation-keys.json');
assert.deepEqual([revocationKeys.issuedByTsa, revocationKeys.timesAreSynthetic, revocationKeys.signaturesMadeForThisVector], [false, true, false]);
assert.deepEqual([revocationKeys.chains, revocationKeys.firstToken, revocationKeys.checkpoints, revocationKeys.keyEnd]
  .map(list => new Set(list.map(item => item.id)).size), [80, 82, 3, 4]);
for (const rule of Object.keys(revocationKeys.rules))
  assert([...revocationKeys.chains, ...revocationKeys.firstToken].some(item => item.expected === rule));
const storedRevocations = json('vectors/stored-proof-revocations.json');
assert.deepEqual([storedRevocations.issuedByTsa, storedRevocations.timesAreSynthetic, storedRevocations.signaturesMadeForThisVector], [false, true, false]);
assert.deepEqual([storedRevocations.stored, storedRevocations.storedEnd].map(list => new Set(list.map(item => item.id)).size), [22, 3]);
const factForms = json('vectors/revocation-fact-forms.json');
assert.deepEqual([factForms.issuedByTsa, factForms.timesAreSynthetic, factForms.signaturesMadeForThisVector], [false, true, false]);
assert.equal(new Set(factForms.cases.map(item => item.id)).size, 21);
const timeForms = json('vectors/validation-time-forms.json');
assert.deepEqual([timeForms.issuedByTsa, timeForms.timesAreSynthetic, timeForms.signaturesMadeForThisVector], [false, true, false]);
assert.deepEqual([timeForms.cases, timeForms.facts].map(list => new Set(list.map(item => item.id)).size), [78, 9]);
const signerCertificate = json('vectors/timestamp-signer-certificate.json');
assert.deepEqual([signerCertificate.issuedByTsa, signerCertificate.timesAreSynthetic], [false, true]);
assert.deepEqual([signerCertificate.cases, signerCertificate.chains]
  .map(list => new Set(list.map(item => item.id)).size), [62, 16]);
for (const rule of Object.keys(signerCertificate.rules))
  assert(signerCertificate.cases.some(item => item.expected === rule));
const purpose = json('vectors/timestamp-certificate-purpose.json');
assert.deepEqual([purpose.issuedByTsa, purpose.timesAreSynthetic], [false, true]);
assert.deepEqual([purpose.forms, purpose.cases, purpose.chains, purpose.rsa]
  .map(list => new Set(list.map(item => item.id)).size), [93, 11, 6, 28]);
for (const rule of Object.keys(purpose.rules))
  for (const list of [purpose.forms, purpose.cases])
    assert(list.some(item => item.expected === rule));
const certificateForm = json('vectors/timestamp-certificate-form.json');
assert.deepEqual([certificateForm.issuedByTsa, certificateForm.timesAreSynthetic], [false, true]);
assert.deepEqual([certificateForm.roots, certificateForm.cases]
  .map(list => new Set(list.map(item => item.id)).size), [196, 11]);
for (const rule of Object.keys(certificateForm.rules))
  assert([...certificateForm.roots, ...certificateForm.cases].some(item => item.expected === rule));
const rsaRootForm = json('vectors/rsa-timestamp-root-form.json');
assert.deepEqual([rsaRootForm.issuedByTsa, rsaRootForm.signaturesMadeForThisVector], [false, false]);
const rsaRootCases = [rsaRootForm.roots, rsaRootForm.pairs, rsaRootForm.responses];
assert.deepEqual(rsaRootCases.map(list => new Set(list.map(item => item.id)).size), [258, 8, 3]);
for (const condition of Object.keys(rsaRootForm.conditions))
  assert(rsaRootCases.flat().some(item => item.condition === condition));
const rsaExponent = json('vectors/rsa-timestamp-key-exponent.json');
assert.deepEqual([rsaExponent.issuedByTsa, rsaExponent.signaturesMadeForThisVector], [false, false]);
assert.deepEqual([rsaExponent.roots, rsaExponent.signers, rsaExponent.responses]
  .map(list => new Set(list.map(item => item.id)).size), [10, 10, 2]);
const critical = json('vectors/timestamp-certificate-critical-extension.json');
assert.deepEqual([critical.issuedByTsa, critical.timesAreSynthetic], [false, true]);
const criticalCases = [critical.cases, critical.chains, critical.forms, critical.rsaRoots,
  critical.rsaResponses];
assert.deepEqual(criticalCases.map(list => new Set(list.map(item => item.id)).size), [27, 5, 18, 16, 12]);
for (const rule of Object.keys(critical.rules))
  assert(criticalCases.flat().some(item => item.expected === rule));
const signedAttributes = json('vectors/timestamp-signed-attributes.json');
assert.deepEqual([signedAttributes.issuedByTsa, signedAttributes.timesAreSynthetic], [false, true]);
const attributeCases = [signedAttributes.cases, signedAttributes.rsa];
assert.deepEqual(attributeCases.map(list => new Set(list.map(item => item.id)).size), [79, 83]);
for (const rule of Object.keys(signedAttributes.rules))
  assert(attributeCases.flat().some(item => item.expected === rule));
const keyUsage = json('vectors/timestamp-certificate-key-usage.json');
assert.deepEqual([keyUsage.issuedByTsa, keyUsage.timesAreSynthetic], [false, true]);
const keyUsageCases = [keyUsage.forms, keyUsage.cases, keyUsage.chains, keyUsage.rsa];
assert.deepEqual(keyUsageCases.map(list => new Set(list.map(item => item.id)).size), [34, 6, 3, 16]);
for (const rule of Object.keys(keyUsage.rules))
  assert(keyUsageCases.flat().some(item => item.expected === rule));
const usageEncoding = json('vectors/timestamp-key-usage-encoding.json');
assert.deepEqual([usageEncoding.issuedByTsa, usageEncoding.timesAreSynthetic], [false, true]);
const encodingCases = [usageEncoding.forms, usageEncoding.cases, usageEncoding.chains, usageEncoding.roots,
  usageEncoding.rsaRoots, usageEncoding.rsa];
assert.deepEqual(encodingCases.map(list => new Set(list.map(item => item.id)).size), [18, 5, 4, 7, 6, 16]);
for (const rule of Object.keys(usageEncoding.rules))
  assert(encodingCases.flat().some(item => item.expected === rule));
const tokenVersions = json('vectors/timestamp-token-versions.json');
assert.deepEqual([tokenVersions.issuedByTsa, tokenVersions.timesAreSynthetic], [false, true]);
const versionCases = [tokenVersions.cases, tokenVersions.changed, tokenVersions.chains,
  tokenVersions.firstLinks, tokenVersions.rsa, tokenVersions.rsaTstInfos];
assert.deepEqual(versionCases.map(list => new Set(list.map(item => item.id)).size), [37, 17, 4, 2, 37, 7]);
for (const rule of Object.keys(tokenVersions.rules))
  assert(versionCases.flat().some(item => item.expected === rule));
const tokenValues = json('vectors/timestamp-token-values.json');
assert.deepEqual([tokenValues.issuedByTsa, tokenValues.timesAreSynthetic], [false, true]);
const valueCases = [tokenValues.cases, tokenValues.changed, tokenValues.chains, tokenValues.rsaTstInfos,
  tokenValues.rsa, tokenValues.rsaCertificates];
assert.deepEqual(valueCases.map(list => new Set(list.map(item => item.id)).size), [43, 1, 5, 57, 3, 3]);
for (const rule of Object.keys(tokenValues.rules))
  assert(valueCases.flat().some(item => item.expected === rule));
const rsaValidity = json('vectors/rsa-timestamp-certificate-validity.json');
assert.deepEqual([rsaValidity.issuedByTsa, rsaValidity.timesAreSynthetic], [false, true]);
const periodCases = [rsaValidity.cases, rsaValidity.withoutValidationTime, rsaValidity.periods];
assert.deepEqual(periodCases.map(list => new Set(list.map(item => item.id)).size), [28, 7, 6]);
for (const rule of Object.keys(rsaValidity.rules))
  assert(periodCases.flat().some(item => item.expected === rule));
const ruleOrder = json('vectors/caller-rule-order.json');
assert.deepEqual([ruleOrder.issuedByTsa, ruleOrder.timesAreSynthetic], [false, true]);
assert.deepEqual(['firstToken', 'olderCaller', 'jwsSignature', 'logTime', 'storedProofs', 'storedEnd', 'checkpoints',
  'chains', 'keyEnd'].map(group => new Set(ruleOrder[group].map(item => item.id)).size), [13, 7, 3, 26, 5, 4, 2, 10, 11]);
const jwsTimed = json('vectors/jws-signature-at-a-validation-time.json');
assert.deepEqual([jwsTimed.issuedByTsa, jwsTimed.timesAreSynthetic], [false, true]);
assert.equal(new Set(jwsTimed.cases.map(item => item.id)).size, 49);
for (const rule of Object.keys(jwsTimed.rules))
  assert(jwsTimed.cases.some(item => item.expected.jwsSignature === rule));
const notRead = json('vectors/timestamp-token-not-read.json');
assert.deepEqual([notRead.issuedByTsa, notRead.timesAreSynthetic], [false, true]);
assert.deepEqual([notRead.cases, notRead.algorithms].map(list => new Set(list.map(item => item.id)).size), [81, 26]);
for (const {expected, unread, limit} of [...notRead.cases, ...notRead.algorithms]) {
  assert.notEqual(expected, 'counts');
  assert.equal(unread, limit !== undefined);
}
const jwsVerified = json('vectors/jws-verification.json');
assert.deepEqual([jwsVerified.issuedByTsa, jwsVerified.timesAreSynthetic], [false, true]);
assert.equal(new Set(jwsVerified.cases.map(item => item.id)).size, 80);
for (const rule of Object.keys(jwsVerified.rules))
  assert(jwsVerified.cases.some(item => item.expected === rule));
const besideRsa = json('vectors/jws-signature-beside-the-rsa-token.json');
assert.deepEqual([besideRsa.issuedByTsa, besideRsa.timesAreSynthetic], [false, true]);
assert.deepEqual([besideRsa.cases, besideRsa.combinations].map(list => new Set(list.map(item => item.id)).size), [10, 17]);
for (const {rsaTokenIsValid, expected} of besideRsa.cases) {
  assert.equal(expected.jwsSignature, 'counts');
  assert(rsaTokenIsValid || expected.firstToken !== 'counts');
}
for (const {count, results} of besideRsa.combinations)
  assert.equal(Object.values(results).reduce((sum, number) => sum + number, 0), count);
assert.equal(json('vectors/log-checkpoint-size-digits.json').cases.length, 3);
const recordContent = json('vectors/operation-record-content.json');
assert.deepEqual([recordContent.issuedByTsa, recordContent.timesAreSynthetic], [false, true]);
assert.equal(new Set(recordContent.cases.map(item => item.id)).size, 43);
for (const rule of Object.keys(recordContent.rules))
  assert(recordContent.cases.some(item => item.expected.atTheValidationTime === rule));
const equation = json('vectors/ed25519-signature-equation.json');
assert.equal(equation.privateScalar, 1);
assert.deepEqual([equation.cases, equation.checkpoints].map(list => new Set(list.map(item => item.id)).size), [37, 5]);
// The vector holds parameters. No value in it is as long as a signature.
assert.doesNotMatch(JSON.stringify([equation.cases, equation.checkpoints]), /[0-9A-Za-z+/=]{65}/);
const identityKey = json('vectors/ed25519-identity-key.json');
assert.deepEqual([identityKey.rScalar, identityKey.s, new Set(identityKey.cases.map(item => item.id)).size], [1, 1, 9]);
assert.doesNotMatch(JSON.stringify(identityKey.cases), /[0-9A-Za-z+/=]{65}/);
const noRevocation = json('vectors/timestamp-certificate-no-revocation-extension.json');
assert.deepEqual([noRevocation.issuedByTsa, noRevocation.timesAreSynthetic], [false, true]);
assert.equal(new Set(noRevocation.cases.map(item => item.id)).size, 6);
for (const rule of Object.keys(noRevocation.rules))
  assert(noRevocation.cases.some(item => item.expected === rule));
for (const {vector, group, id, member = 'expected', stated} of [...rsaExponent.superseded, ...critical.superseded, ...signedAttributes.superseded,
  ...keyUsage.superseded, ...tokenVersions.superseded, ...usageEncoding.superseded])
  assert.equal(json('vectors/' + vector)[group].find(item => item.id === id)[member], stated);
const timed = json('vectors/classical-evidence-at-a-validation-time.json');
assert.deepEqual([timed.issuedByTsa, timed.timesAreSynthetic], [false, true]);
assert.deepEqual([timed.firstToken, timed.checkpoints].map(list => new Set(list.map(item => item.id)).size), [26, 20]);
const timedResults = new Set([...timed.firstToken.map(item => item.expected),
  ...timed.checkpoints.flatMap(item => Object.values(item.expected))]);
for (const rule of Object.keys(timed.rules)) assert(timedResults.has(rule));
const recordOlder = json('vectors/log-record-older.json');
assert.deepEqual([recordOlder.privateKeysPublic, recordOlder.timesAreSynthetic], [true, true]);
const recordCases = [...recordOlder.older, ...recordOlder.changes];
assert.equal(new Set(recordCases.map(item => item.id)).size, 30);
assert.deepEqual([...new Set(recordCases.flatMap(({oldKey, newKey}) =>
  [oldKey, newKey ?? oldKey].flatMap(({from, to}) => [from, to])))].sort(),
Object.keys(recordOlder.notes).sort());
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
const cborHeads = json('vectors/source-v6-cbor-head-forms.json');
assert.equal(new Set(cborHeads.cases.map(item => `${item.call} ${item.hex}`)).size, 79);
assert.equal(new Set(cborHeads.cases.map(item => item.id)).size, 79);
assert.deepEqual([...new Set(cborHeads.cases.map(item => item.expected))].sort(),
  ['read', ...Object.keys(cborHeads.rules)].sort());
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
const acceptedKeys = json('vectors/ed25519-public-key-accepted.json');
assert.equal(new Set(acceptedKeys.keys.map(item => item.publicKeyHex)).size, 7);
for (const {publicKeyHex, order, expected} of acceptedKeys.keys) {
  assert.match(publicKeyHex, /^[a-f0-9]{64}$/);
  assert(Object.hasOwn(acceptedKeys.orders, order));
  assert.equal(expected, 'read');
}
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
