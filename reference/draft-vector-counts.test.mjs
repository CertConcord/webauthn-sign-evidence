import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {present} from './superseded.mjs';

// The counts that draft.md and README.md state for a vector are compared with the vector. In a
// phrase, # stands for a number, as digits or as a word. A stated result is the present one.
const text = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8');
const files = {draft: text('draft.md'), readme: text('README.md')};
const vectorOf = name => JSON.parse(text(`vectors/${name}.json`));

const units = ['zero', 'one', 'two', 'three', 'four', 'five', 'six', 'seven', 'eight', 'nine', 'ten',
  'eleven', 'twelve', 'thirteen', 'fourteen', 'fifteen', 'sixteen', 'seventeen', 'eighteen', 'nineteen'];
const tens = ['twenty', 'thirty', 'forty', 'fifty', 'sixty', 'seventy', 'eighty', 'ninety'];
function numberOf(word) {
  if (/^\d+$/.test(word)) return Number(word);
  const [first, second] = word.toLowerCase().split('-');
  if (tens.includes(first))
    return 20 + 10 * tens.indexOf(first) + (second === undefined ? 0 : units.indexOf(second));
  assert(units.includes(first) && second === undefined, `not a number: ${word}`);
  return units.indexOf(first);
}

const escaped = phrase => phrase.replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replaceAll('#', '([\\w-]+)');
function stated(source, phrase) {
  const found = [...source.matchAll(new RegExp(escaped(phrase), 'g'))];
  assert.equal(found.length, 1, `the phrase is there ${found.length} times: ${phrase}`);
  return found[0].slice(1).map(numberOf);
}

const count = (list, wanted) => list.filter(wanted).length;
const changed = list => count(list, ({changes}) => changes.length > 0);
const is = value => ({expected}) => expected === value;
const accepted = ({expected}) => expected.result === 'accept';
const now = (name, group) => present(`${name}.json`, group, vectorOf(name)[group]);
const size = name => Object.entries(vectorOf(name)).filter(([group, value]) =>
  Array.isArray(value) && group !== 'superseded').reduce((sum, [, list]) => sum + list.length, 0);
const link = name => `vector](vectors/${name}.json) `;

const rows = [];
const add = (name, phrase, ...values) => rows.push({name, phrase, values});
const holds = (name, phrase, ...values) => add(name, link(name) + 'holds ' + phrase, ...values);

{
  const {supportList: [parents], excludedPairs, expectedSupportedPairs} = vectorOf('source-v6-ml-dsa-example');
  const name = 'source-v6-ml-dsa-example';
  add(name, 'Its # listed parent algorithms', parents.length);
  add(name, 'the two index ranges exclude # of # pairs. The model derives the remaining #',
    excludedPairs.length, parents.length ** 2, expectedSupportedPairs);
}
add('source-v6-sign-support-cbor', '# byte cases pin both signed endpoints',
  vectorOf('source-v6-sign-support-cbor').algorithmIdentifierBoundaryCases.length);
{
  const {cases} = vectorOf('source-v6-args-framing');
  const refused = count(cases, ({framing}) => framing === 'REJECT');
  add('source-v6-args-framing', 'fixes # args shapes, the two no-args controls and # malformed outer representations',
    cases.length - refused, refused);
}
add('source-v6-cose-args-conditional', '[#-case conditional table](vectors/source-v6-cose-args-conditional.json)',
  vectorOf('source-v6-cose-args-conditional').cases.length);
add('source-v6-cose-args-parameter-conditional',
  '[#-case conditional table](vectors/source-v6-cose-args-parameter-conditional.json)',
  vectorOf('source-v6-cose-args-parameter-conditional').cases.length);
{
  const {smallOrderPoints, nonCanonicalEncodings, notOnCurve} = vectorOf('ed25519-public-key-boundary');
  add('ed25519-public-key-boundary',
    'lists the # small-order points, # non-canonical encodings and # off-curve encoding',
    smallOrderPoints.length, nonCanonicalEncodings.length, notOnCurve.length);
}
{
  const {keys} = vectorOf('ed25519-public-key-accepted');
  const mixed = count(keys, ({order}) => order === 'mixed');
  holds('ed25519-public-key-accepted', '# keys that pass the check, # of prime order and # of mixed order',
    keys.length, keys.length - mixed, mixed);
  add('ed25519-public-key-accepted', '# of the seven end with the byte `7f`',
    count(keys, ({publicKeyHex}) => publicKeyHex.endsWith('7f')));
}
{
  const {cases} = vectorOf('source-v6-cbor-head-forms');
  holds('source-v6-cbor-head-forms', '# maps, # of which are read', cases.length, count(cases, is('read')));
}
{
  const {cases} = vectorOf('log-proof-artifact-forms');
  const unread = count(cases, ({expected}) => expected.startsWith('artifact-'));
  holds('log-proof-artifact-forms', '# copies of the stored proof', cases.length);
  add('log-proof-artifact-forms', '# of the others are not read', unread);
  add('log-proof-artifact-forms', 'The other # can be read, and the verification refuses them',
    cases.length - unread - count(cases, is('verified')));
}
add('valid-first-transaction-replacement', 'reuses # independently signed test-root RFC 3161 pairs',
  vectorOf('valid-first-transaction-replacement').transactions.length);
{
  const {operation, renewal, checkpoints} = vectorOf('covered-record-form');
  const all = [operation, renewal, checkpoints].flat();
  holds('covered-record-form', '# records, # that cover their content and # that cover nothing',
    all.length, count(all, is('covers')), count(all, is('covers-nothing')));
}
holds('record-reader-boundaries', '# changed copies of stored records', size('record-reader-boundaries'));
{
  const {records, callers, outer, later} = vectorOf('record-form-boundaries');
  const refused = list => count(list, ({expected}) => expected.startsWith?.('record-'));
  holds('record-form-boundaries', '# changed copies of covered records, # of which are read',
    records.length, records.length - refused(records));
  add('record-form-boundaries', '# decisions compare a log time record', callers.length);
  add('record-form-boundaries', 'also holds # outer records, # of which are restored, and # later records, # of which is restored',
    outer.length, count(outer, is('read')), later.length, count(later, is('read')));
}
{
  const {cases, refused} = vectorOf('timestamp-accuracy');
  holds('timestamp-accuracy',
    '# cases over the operation record and the RSA renewal record, and # validly signed tokens with a wrong form',
    cases.length, refused.length);
}
{
  const {cases, otherTokens} = vectorOf('timestamp-certificate-validity');
  holds('timestamp-certificate-validity',
    '# cases at both ends of the period, # that count, # from outside it and # that only the deadline stops',
    cases.length, count(cases, is('counts')), count(cases, is('outside-the-validity-period')),
    count(cases, is('not-before-the-deadline')));
  add('timestamp-certificate-validity', '# more tokens cover the records of the renewal and checkpoint sections',
    otherTokens.length);
}
{
  const {cases} = vectorOf('timestamp-token-chain');
  const counts = count(cases, is('counts'));
  holds('timestamp-token-chain', '# cases, # that count and # that do not', cases.length, counts,
    cases.length - counts);
}
{
  const {cases} = vectorOf('timestamp-token-chain-of-three');
  const stating = cases.filter(({revocations}) => revocations);
  const time = count(cases, ({expected}) => ['earlier-than-the-renewed-token', 'outside-its-certificates'].includes(expected));
  holds('timestamp-token-chain-of-three', '# cases, # of which count. In one there is no fault, # have one wrong link, '
    + '# have one token with a wrong time, and in # the caller states revoked certificates',
  cases.length, count(cases, is('counts')), cases.length - stating.length - time - 1, time, stating.length);
}
{
  const name = 'caller-rule-pairs', {cases, runs, parts} = vectorOf(name);
  holds(name, '# cases and # runs for the callers', cases.length, runs.length);
  add(name, 'all combinations of # chains, # sets of roots, # validation times and # lists of facts',
    ...['chains', 'roots', 'times', 'facts'].map(part => parts[part].length));
  const without = runs.filter(({record}) => record === undefined).map(run => run.count);
  add(name, 'without evidence and the # combinations of the times and facts', without[0]);
  assert(without.every(number => number === parts.times.length * parts.facts.length && number === without[0]));
  const runsOf = caller => count(runs, run => run.caller === caller && run.record === 'operation');
  add(name, 'There are # runs with each record for the RSA token', runsOf('rsaToken'));
  add(name, 'and # for the log checkpoints, one for each signature', runsOf('checkpointSignature'));
  add(name, 'In # cases of the log checkpoints the facts also have a wrong form', count(cases, ({caller, revocations, expected}) =>
    caller === 'checkpointSignature' && revocations?.length === 1 && !('certificate' in revocations[0]) && expected !== 'revocation-form'));
  add(name, 'The runs have # results, # of which are `counts`', runs.reduce((sum, run) => sum + run.count, 0),
    runs.reduce((sum, {results}) => sum + (results.counts ?? 0), 0));
}
{
  const name = 'log-key-end-rule-pairs', {cases, runs, parts} = vectorOf(name);
  const wrongForm = cases.filter(({revocations}) => revocations?.length === 1 && !('certificate' in revocations[0]));
  holds(name, '# cases and # runs for the same caller', cases.length, runs.length);
  add(name, 'A run is one of # logs with one of # records and each combination of # chains, # sets of roots, # times and # lists of facts',
    Object.keys(parts.logs).length, new Set(runs.flatMap(({record}) => record ?? [])).size,
    ...['chains', 'roots', 'times', 'facts'].map(part => parts[part].length));
  assert(runs.every(({record, count: number}) => record !== undefined || number === parts.times.length));
  add(name, 'or one log without evidence at the # times', parts.times.length);
  add(name, 'Of the # results of the runs, # are `counts`', runs.reduce((sum, run) => sum + run.count, 0),
    runs.reduce((sum, {results}) => sum + (results.counts ?? 0), 0));
  add(name, 'Facts of a wrong form are in # cases, # of which count or stop at the missing validation time',
    wrongForm.length, count(wrongForm, ({expected}) => ['counts', 'no-validation-time'].includes(expected)));
}
{
  const {chains, firstToken, checkpoints} = vectorOf('timestamp-certificate-revoked');
  holds('timestamp-certificate-revoked', '# chains over the operation record, # of which count and # of which '
    + 'have facts of a wrong form. It also has # cases of the RSA token, # of which count, and # of the two checkpoint signatures',
  chains.length, count(chains, is('counts')), count(chains, is('revocation-form')), firstToken.length,
  count(firstToken, is('counts')), checkpoints.length);
}
{
  const name = 'timestamp-revocation-keys', {certificates, chains, firstToken, checkpoints, keyEnd} = vectorOf(name);
  add(name, 'It has # certificates, each a copy of a stored one with another public key field, which can hold the same key: # chains over the operation record, '
    + '# cases of the RSA token, # of the two checkpoint signatures and # of a log key that has ended',
  Object.keys(certificates).length, chains.length, firstToken.length, checkpoints.length, keyEnd.length);
  add(name, 'In # cases of the operation and the RSA token the key is that of the token and no renewal came in time',
    count([...chains, ...firstToken], ({expected}) => ['not-renewed-before-revocation', 'no-renewal', 'after-the-deadline'].includes(expected)));
}
{
  const name = 'revocation-fact-forms', {cases} = vectorOf(name);
  holds(name, '# cases on the form of a fact in JSON', cases.length);
  add(name, 'In # of them the facts have a wrong form', count(cases, is('revocation-form')));
}
{
  const name = 'validation-time-forms', {cases, facts} = vectorOf(name);
  holds(name, '# cases of a validation time for the example callers, # of which count, and # cases of a fact with a time of a wrong form',
    cases.length, count(cases, is('counts')), facts.length);
  add(name, 'The result is `validation-time-form` in # of the cases of a validation time', count(cases, is('validation-time-form')));
}
{
  const name = 'stored-proof-revocations', {stored, storedEnd} = vectorOf(name), every = [...stored, ...storedEnd];
  holds(name, '# cases with facts about revoked certificates for a stored proof or a change of the log key, # of them for a change',
    every.length, count(every, ({expected}) => 'newKey' in expected));
  add(name, 'In # cases the signature counts for the old key although a fact names a certificate',
    count(every, ({expected, revocations}) => expected.oldKey === 'counts' && revocations.some(({certificate}) => certificate)));
}
{
  const {superseded} = vectorOf('timestamp-signed-attributes');
  const [cases, rsa] = ['cases', 'rsa'].map(group => now('timestamp-signed-attributes', group));
  holds('timestamp-signed-attributes', '# ML-DSA-87 tokens over the operation record, # of which are read, '
    + 'and # changed copies of the stored RSA response, # of which leave it as it is',
  cases.length, count(cases, is('read')), rsa.length, count(rsa, is('read')));
  add('timestamp-signed-attributes', '`superseded` lists # case of the certificate purpose vector', superseded.length);
}
{
  const {read, refused, refusedAnchors, renewals} = vectorOf('timestamp-token-form');
  holds('timestamp-token-form', '# tokens that are read, a leap day and a midnight, and # tokens with a valid '
    + 'ML-DSA-87 signature and a wrong form', read.length, refused.length);
  add('timestamp-token-form', 'It also holds # root certificates with the key of the test root', refusedAnchors.length);
  add('timestamp-token-form', 'Its # renewal tokens of 2036', Object.keys(renewals).length);
}
{
  const {tokens} = vectorOf('timestamp-token-fields');
  const read = count(tokens, ({result}) => result === 'accepted');
  holds('timestamp-token-fields', '# tokens with valid signatures that this reader refuses', tokens.length - read);
  add('timestamp-token-fields', 'each with the name of its rule, and # that it reads', read);
}
{
  const {cases, algorithms, fieldTokens} = vectorOf('timestamp-token-not-read');
  holds('timestamp-token-not-read', '# chains, none of which counts. In # of them `unread` is true',
    cases.length, count(cases, ({unread}) => unread));
  add('timestamp-token-not-read', 'In # others only the two algorithms of the signer change, and `unread` is true in # of these',
    algorithms.length, count(algorithms, ({unread}) => unread));
  add('timestamp-token-not-read', 'It also names the limit of # tokens of the timestamp token fields vector',
    Object.keys(fieldTokens.limits).length);
  const {supportLists} = vectorOf('support-list-length');
  holds('support-list-length', '# lists with # or # items in one of the arrays, # of which are read',
    supportLists.length, 64, 65, count(supportLists, ({result}) => result === 'accepted'));
}
{
  const name = 'timestamp-certificate-form', {roots, tokens, cases} = vectorOf(name);
  const read = count(now(name, 'roots'), is('read'));
  holds(name, 'the test root and # changed copies of it. The readers accept # of these # for the same token. '
    + 'The vector states an earlier result for # more', changed(roots), read, roots.length,
  count(roots, is('read')) - read);
  assert.equal(roots.length - changed(roots), 1);
  add(name, 'It also holds # tokens over the operation record and # cases, # of which are read',
    Object.keys(tokens).length, cases.length, count(now(name, 'cases'), is('read')));
}
{
  const {pairs, responses} = vectorOf('rsa-timestamp-root-form'), roots = now('rsa-timestamp-root-form', 'roots');
  holds('rsa-timestamp-root-form', 'the stored RSA root and # changed copies of it. The readers accept # of these #',
    changed(roots), count(roots, is('read')), roots.length);
  assert.equal(roots.length - changed(roots), 1);
  add('rsa-timestamp-root-form', 'It also holds # changed copies of that response, all refused', responses.length);
  add('rsa-timestamp-root-form', 'so # pairs of changed certificates compare only the identifiers', pairs.length);
  assert.equal(count(responses, is('read')), 0);
}
{
  const name = 'rsa-timestamp-key-exponent', {roots, signers, responses} = vectorOf(name);
  holds(name, 'the stored root and # changed copies of it, and the stored certificate of the signer and # changed copies '
    + 'of that. # of the # have the form in each group', changed(roots), changed(signers), count(roots, is('read')), roots.length);
  assert.deepEqual([signers.length, count(signers, is('read'))], [roots.length, count(roots, is('read'))]);
  for (const list of [roots, signers]) assert.equal(list.length - changed(list), 1);
  add(name, 'It also holds # whole responses', responses.length);
}
{
  const {cases, chains} = vectorOf('timestamp-signer-certificate'), read = count(cases, is('read'));
  holds('timestamp-signer-certificate', '# tokens over the operation record. # are read, and # are refused',
    cases.length, read, cases.length - read);
  add('timestamp-signer-certificate', 'It also holds # chains that compare a token with a copy', chains.length);
  add('timestamp-signer-certificate', '# chains count, and none with an exchanged certificate does',
    count(chains, is('counts')));
}
{
  const name = 'timestamp-certificate-purpose', [forms, cases, chains, rsa] =
    ['forms', 'cases', 'chains', 'rsa'].map(group => now(name, group));
  holds(name, '# forms of the certificate fields after the public key, # of which pass. It also holds # tokens '
    + 'over the operation record, # of which are read, and # chains, # of which count',
  forms.length, count(forms, is('read')), cases.length, count(cases, is('read')), chains.length,
  count(chains, is('counts')));
  add(name, '# more cases are changed copies of the stored RSA responses, all refused, # of them with a damaged certificate',
    rsa.length, count(rsa, ({id}) => id.startsWith('rsa-certificate-with')));
  assert.equal(count(rsa, is('read')), 0);
  add(name, 'and its rule is one of the #', Object.keys(vectorOf('rsa-timestamp-response').rules).length
    + Object.keys(vectorOf(name).rsaRules).length);
}
{
  const {cases, chains, forms, rsaRoots, rsaResponses, superseded} = vectorOf('timestamp-certificate-critical-extension');
  const rsa = [rsaRoots, rsaResponses].flat();
  holds('timestamp-certificate-critical-extension', '# cases of an ML-DSA-87 token over the operation record, '
    + '# of which are read, # chains, # of which count, and # forms of the fields after the public key, # of which pass',
  cases.length, count(cases, is('read')), chains.length, count(chains, is('counts')), forms.length,
  count(forms, is('read')));
  add('timestamp-certificate-critical-extension',
    '# more cases are changed copies of the stored RSA root and response, # of which are read',
    rsa.length, count(rsa, is('read')));
  add('timestamp-certificate-critical-extension',
    '# cases of the certificate purpose vector and the certificate form vector state a result of that rule',
    superseded.length);
}
{
  const name = 'timestamp-certificate-key-usage', {cases, chains, rsa, superseded} = vectorOf(name);
  const forms = now(name, 'forms');
  const forbidden = /^rsa-digital-signature-and-(key-encipherment|data-encipherment|key-agreement|encipher-only|decipher-only)$/;
  const pass = rsa.filter(({id}) => forbidden.test(id));
  assert(pass.every(is('certificate-chain')));
  holds(name, '# forms of the fields after the public key, # of which pass, # cases of an ML-DSA-87 token over '
    + 'the operation record, # of which are read, and # chains, # of which counts',
  forms.length, count(forms, is('read')), cases.length, count(cases, is('read')), chains.length,
  count(chains, is('counts')));
  add(name, '# more cases are changed copies of the stored RSA response. # have one of the # bits each and pass '
    + 'the rule on the purpose. # of the other # have the bit for `keyCertSign` without the CA flag and fail it',
  rsa.length, pass.length, 5, count(rsa, is('certificate-purpose')), rsa.length - pass.length);
  add(name, 'The earlier rule accepted # forms of the certificate purpose vector that are refused now', superseded.length);
}
{
  const name = 'timestamp-key-usage-encoding';
  const {forms, cases, chains, roots, rsaRoots, rsa, superseded} = vectorOf(name);
  holds(name, '# forms of the fields after the public key, # of which pass, # cases of an ML-DSA-87 token over '
    + 'the operation record, # of which are read, and # chains, # of which counts',
  forms.length, count(forms, is('read')), cases.length, count(cases, is('read')), chains.length,
  count(chains, is('counts')));
  add(name, 'In # of the other chains the caller knows of a revoked certificate whose key usage has zero bits',
    count(chains, ({revocations}) => revocations?.some(({certificate}) => certificate.includes('zero-bits'))));
  assert.equal(count(roots, is('read')), count(rsaRoots, is('read')));
  add(name, '# more cases are changed copies of the test root, and # of the stored RSA root; # of each are accepted',
    roots.length, rsaRoots.length, count(roots, is('read')));
  add(name, 'The last # are changed copies of the stored RSA response, # of which fail the rule on the purpose. '
    + 'No RSA signature was made, so the chain refuses the other #',
  rsa.length, count(rsa, is('certificate-purpose')), count(rsa, is('certificate-chain')));
  add(name, '`superseded` lists # form or root in each of the certificate purpose, key usage, certificate form and '
    + 'RSA root form vectors', superseded.length / new Set(superseded.map(item => item.vector)).size);
  assert.equal(new Set(superseded.map(item => item.vector)).size, 4);
}
{
  const name = 'timestamp-token-versions';
  const {cases, changed, chains, firstLinks, rsa, rsaTstInfos, superseded} = vectorOf(name);
  const linked = [chains, firstLinks].flat();
  holds(name, '# ML-DSA-87 tokens over the operation record, # of which are read, # copies of one of them with '
    + 'another version of `SignedData` or `SignerInfo`, all refused, and # chains, # of which count',
  cases.length, count(cases, is('read')), changed.length, linked.length, count(linked, is('counts')));
  assert.equal(count(changed, is('read')), 0);
  add(name, 'It also holds # changed copies of the stored RSA response and # `TSTInfo` values for the reader of '
    + 'the RSA tokens, # of which is read', rsa.length, rsaTstInfos.length, count(rsaTstInfos, is('read')));
  const from = wanted => count(superseded, ({vector}) => vector === wanted);
  add(name, '`superseded` lists # cases of the signed attribute vector and # of the certificate form vector. '
    + 'The earlier rules refused # of these under another rule and accepted #',
  from('timestamp-signed-attributes.json'), from('timestamp-certificate-form.json'),
  count(superseded, ({stated: was}) => was !== 'read'), count(superseded, ({stated: was}) => was === 'read'));
}
{
  const name = 'timestamp-token-values';
  const {cases, changed, chains, rsaTstInfos, rsa, rsaCertificates} = vectorOf(name);
  holds(name, '# ML-DSA-87 tokens over the operation record, # of which are read, # copy of such a token with a '
    + 'damaged signature, and # chains, # of which count',
  cases.length, count(cases, is('read')), changed.length, chains.length, count(chains, is('counts')));
  add(name, 'It also holds # `TSTInfo` values for the reader of the RSA tokens, # of which are read, # RSA '
    + 'responses, # of which counts, and # certificates of the RSA signer, # of which is read',
  rsaTstInfos.length, count(rsaTstInfos, is('read')), rsa.length, count(rsa, is('counts')),
  rsaCertificates.length, count(rsaCertificates, is('read')));
}
{
  const {cases, forms} = vectorOf('rsa-timestamp-response');
  holds('rsa-timestamp-response', '# cases, # of which count. OpenSSL `ts -verify` accepts these # too',
    cases.length, count(cases, is('counts')), count(cases, is('counts')));
  add('rsa-timestamp-response', 'It also holds # forms of these cases, all refused', forms.length);
  assert.equal(count(forms, is('counts')) + count(forms, is('read')), 0);
}
{
  const {firstToken, checkpoints} = vectorOf('classical-evidence-at-a-validation-time');
  holds('classical-evidence-at-a-validation-time', '# cases of the RSA token, # of which count, and # cases of '
    + 'the two checkpoint signatures', firstToken.length, count(firstToken, is('counts')), checkpoints.length);
  add('classical-evidence-at-a-validation-time', 'with one result for each signature; in # of them both count',
    count(checkpoints, ({expected}) => expected.previous === 'counts' && expected.current === 'counts'));
}
{
  const name = 'rsa-timestamp-certificate-validity';
  const {cases, withoutValidationTime, periods, certificatePeriods} = vectorOf(name);
  holds(name, '# cases of this token at a validation time, # of which count, and # for the caller without one',
    cases.length, count(cases, is('counts')), withoutValidationTime.length);
  add(name, '# more cases give the callers other periods than those in the response, # of them for the TSA certificate', periods.length,
    count(periods, item => String(item.signerPeriod) !== String(certificatePeriods.rsa)));
}
{
  const name = 'timestamp-certificate-no-revocation-extension';
  const {cases} = vectorOf(name);
  holds(name, '# cases, # with another signer certificate and # with another RSA root', cases.length,
    count(cases, ({token}) => token), count(cases, ({rsaRoot}) => rsaRoot));
}
{
  const {cases} = vectorOf('log-ml-dsa-87-checkpoint-rejections');
  const paired = cases.filter(({pairedWith}) => pairedWith !== undefined);
  assert(paired.every(({expected}) => expected.result === 'reject'));
  add('log-ml-dsa-87-checkpoint-rejections', link('log-ml-dsa-87-checkpoint-rejections') + 'adds # rejected cases',
    paired.length);
  // The length of the ML-DSA-44 signature stops that case before the verification.
  add('log-ml-dsa-87-checkpoint-rejections', '# of them reach signature verification and fail there', count(paired,
    ({id, expected}) => expected.reason === 'invalid-signature' && id !== 'ml-dsa-44-signature'));
}
{
  const vector = vectorOf('accepted-input-limits');
  const all = Object.values(vector).filter(Array.isArray).flat();
  holds('accepted-input-limits', '# accepted inputs, most of them valid inputs', count(all, ({result}) => result === 'accepted'));
  add('accepted-input-limits', 'Its # refused inputs lie next to a limit', count(all, ({result}) => result !== 'accepted'));
  add('accepted-input-limits', '# inputs of the attestation format gate miss one condition each',
    count(vector.attestationGate, is(false)));
  add('accepted-input-limits', 'and # operations miss one verified fact each',
    count(vector.operations, ({expected}) => expected.length === 1));
}
{
  const all = Object.values(vectorOf('input-form-rejections')).filter(Array.isArray).flat();
  const kept = count(all, ({result}) => result === 'accepted');
  holds('input-form-rejections', '# refused inputs for the reference modules', all.length - kept);
  add('input-form-rejections', 'the source of that rule, and # accepted inputs', kept);
}
add('ninth snapshot', 'The # cases with a `ninthSnapshot` value',
  count(Object.values(vectorOf('input-form-rejections')).filter(Array.isArray).flat(), item => 'ninthSnapshot' in item));
{
  const {accepted: kept, rejected} = vectorOf('log-larger-tree');
  holds('log-larger-tree', '# accepted proofs and # rejected changes', kept.length, rejected.length);
  add('log-larger-tree', '# proofs use one log of up to 65537 entries', count(kept, item => item.size <= 65537));
}
{
  const {cases} = vectorOf('log-equal-size-checkpoint'), kept = count(cases, accepted);
  holds('log-equal-size-checkpoint', '# cases with the expected error of each rejection: # accepted pairs of size five',
    cases.length, kept);
  add('log-equal-size-checkpoint', 'and # rejected ones, including another root of size five', cases.length - kept);
}
{
  const {accepted: kept, rejected} = vectorOf('log-older-proof');
  holds('log-older-proof', '# accepted and # rejected cases', kept.length, rejected.length);
}
{
  const {cases, notes} = vectorOf('log-older-proof-small-trees');
  holds('log-older-proof-small-trees', '# cases with trees of five to ten entries, # of which are accepted',
    cases.length, count(cases, is('read')));
  add('log-older-proof-small-trees', '# cases have an accepted checkpoint of the same size and root, and # have a node',
    count(cases, is('accepted-not-larger')), count(cases, is('consistency-node')));
  add('log-older-proof-small-trees', 'The # checkpoints are new signatures', Object.keys(notes).length);
}
holds('log-signature-transition', '# cases over sizes three, five and seven', vectorOf('log-signature-transition').cases.length);
{
  const {cases} = vectorOf('log-key-change'), kept = count(cases, ({expected}) => accepted({expected: expected.change}));
  const both = cases.filter(({expected: {oldKey, newKey, change}}) =>
    oldKey.result === 'accept' && newKey.result === 'accept' && change.result === 'reject');
  const shared = count(both, ({expected}) => expected.change.error.endsWith('do not share one checkpoint'));
  holds('log-key-change', '# cases over sizes three, five and seven, # accepted and # refused',
    cases.length, kept, cases.length - kept);
  add('log-key-change', 'In # refused cases both steps accept and only the order across the keys fails; in #, the steps',
    both.length - shared, shared);
}
{
  const {cases} = vectorOf('log-time-coverage');
  holds('log-time-coverage', '# cases over sizes three and five, # of which count', cases.length, count(cases, is('counts')));
}
{
  const {older, changes} = vectorOf('log-record-older');
  holds('log-record-older', '# cases of a larger checkpoint and # of a key change', older.length, changes.length);
}
{
  const {cases, stored} = vectorOf('log-time-after-key-end'), counts = count(cases, is('counts'));
  holds('log-time-after-key-end', '# cases on the proofs of the log time vector, # that count and # that do not',
    cases.length, counts, cases.length - counts);
  add('log-time-after-key-end', '# more cases use a larger checkpoint or a key change', stored.length);
  add('log-time-after-key-end', 'the signature counts in # of them',
    count(stored, ({expected}) => Object.values(expected).includes('counts')));
}
{
  const name = 'jws-signature-at-a-validation-time', {cases} = vectorOf(name);
  const only = (one, other) => count(cases, ({expected}) => expected[one] === 'counts' && expected[other] !== 'counts');
  const counts = one => count(cases, ({expected}) => expected[one] === 'counts');
  holds(name, '# cases, each with both results', cases.length);
  add(name, 'The JWS signature counts in # of them and the RSA token in #', counts('jwsSignature'), counts('firstToken'));
  add(name, 'In # cases only the JWS signature counts, and in # only the RSA token',
    only('jwsSignature', 'firstToken'), only('firstToken', 'jwsSignature'));
  add(name, 'In # cases two rules of the caller for the JWS signature fail',
    cases.length - cases.findIndex(({id}) => id === 'no-evidence-and-form'));
}
{
  const name = 'jws-verification', {cases, laterRules} = vectorOf(name);
  holds(name, '# cases of this caller, # of which count', cases.length,
    count(cases, ({expected}) => expected === 'counts'));
  add(name, 'In # cases a token in time covers the snapshot and the key that the caller holds',
    count(cases, ({id, evidence}) => evidence?.record === id));
  add(name, 'In # cases two rules fail', count(cases, ({id}) => /^jws-not-(read|verified)-and-/.test(id)));
  add(name, 'each of the # other results of the caller', Object.keys(laterRules).length);
}
{
  const name = 'jws-signature-beside-the-rsa-token', {cases, combinations} = vectorOf(name);
  holds(name, '# cases, in all of which the JWS signature counts', cases.length);
  assert(cases.every(({expected}) => expected.jwsSignature === 'counts'));
  add(name, 'In # of them the RSA response in `S1` is a changed copy', count(cases, ({rsaTokenIsValid}) => !rsaTokenIsValid));
  add(name, 'refuses these #', count(cases, ({rsaTokenIsValid}) => !rsaTokenIsValid));
  add(name, 'In # other cases the ML-DSA-87 token is from around the end', count(cases, ({testDeadline}) => testDeadline));
  const of = file => combinations.filter(({vector}) => vector === file + '.json');
  const total = (list, ...results) => list.reduce((sum, item) => sum + (results.length === 0 ? item.count :
    results.reduce((part, result) => part + (item.results[result] ?? 0), 0)), 0);
  const [verified, timed, own] = ['jws-verification', 'jws-signature-at-a-validation-time', name].map(of);
  add(name, 'results of this caller for # records', combinations.length);
  add(name, '# are the records of the JWS verification vector with # combinations. Of these, # stop at the snapshot or the key in the record, and # counts',
    verified.length, total(verified), total(verified, 'snapshot-not-covered', 'jws-key-not-covered'), total(verified, 'counts'));
  add(name, 'that covers the snapshot, the root and the key has #, of which # count', total(timed), total(timed, 'counts'));
  add(name, 'The last record has # with new tokens', total(own));
}
{
  const name = 'operation-record-content', {cases} = vectorOf(name);
  holds(name, '# cases, each with the results of both callers', cases.length);
  add(name, 'The signature counts in # of them without a validation time and in # with one',
    count(cases, ({expected}) => expected.withoutAValidationTime),
    count(cases, ({expected}) => expected.atTheValidationTime === 'counts'));
  add(name, 'In # cases two rules of the caller with a validation time fail',
    cases.length - cases.findIndex(({id}) => id === 'no-evidence-and-form'));
}
{
  const name = 'ed25519-signature-equation', {cases, checkpoints} = vectorOf(name);
  const met = count(cases, ({equations}) => equations.withoutCofactor), valid = count(cases, is(true));
  holds(name, '# signatures of an operation and # pairs of checkpoint signatures', cases.length, checkpoints.length);
  add(name, '# of the # are valid here', valid, cases.length);
  add(name, '# meet the equation with the cofactor and # the one without it, and # of those # have an `R` of small order',
    count(cases, ({equations}) => equations.withCofactor), met, met - valid, met);
}
{
  const {cases} = vectorOf('ed25519-identity-key');
  const different = member => new Set(cases.map(item => item[member])).size;
  holds('ed25519-identity-key', '# cases, the # encodings of the identity at each of the # places',
    cases.length, different('publicKeyHex'), different('place'));
}
{
  const {cases} = vectorOf('log-checkpoint-size-digits');
  holds('log-checkpoint-size-digits', '# checkpoints with sizes of #, # and # digits', cases.length, ...cases.map(item => item.count));
}
{
  const vector = vectorOf('caller-rule-order');
  const alone = vector.jwsSignature.length + vector.storedEnd.length +
    count(vector.logTime, ({id}) => id.startsWith('record-with-'));
  holds('caller-rule-order', '# cases for the example callers', size('caller-rule-order'));
  add('caller-rule-order', 'In # of them two rules fail and every rule between them holds', size('caller-rule-order') - alone);
  add('caller-rule-order', 'The other # hold conditions of three callers', alone);
}

test('the draft states the counts of its vectors', async context => {
  for (const {name, phrase, values} of rows)
    await context.test(`${name}: ${phrase.slice(-60)}`, () =>
      assert.deepEqual(stated(files.draft, phrase), values));
});

test('each paragraph that says what a vector holds is compared', () => {
  const phrases = rows.map(({phrase}) => phrase);
  const held = [...files.draft.matchAll(/vector\]\(vectors\/([\w-]+)\.json\) (?:holds|adds) /g)].map(([whole]) => whole);
  assert(held.length > 20);
  assert.deepEqual(held.filter(start => !phrases.some(phrase => phrase.startsWith(start))), []);
});

test('the draft names the roots in the runs for the RSA token', () => {
  const named = /one for each of the roots (.*?) of the RSA certificate validity vector/.exec(files.draft)[1].match(/[\w-]+(?=`)/g);
  const used = new Set(vectorOf('caller-rule-pairs').runs.flatMap(({rsaRoot}) => rsaRoot ?? []));
  assert.deepEqual(named, [...used]);
});

test('the draft and the README state the counts of the second reader', () => {
  const reader = text('tools/second-reader/compare.py');
  const total = Number(/^CASES = (\d+)$/m.exec(reader)[1]);
  const [, first, list] = /reads (\d+) cases in Python by this section, and the workflow runs it: (.*?)\. Node\.js/
    .exec(files.draft);
  assert.equal(Number(first), total);
  const twoRules = /^TWO_RULES = \{\n([\s\S]*?)^\}/m.exec(reader)[1];
  assert.deepEqual(stated(files.draft, 'The reader reports another rule than the vector for # inputs'),
    [twoRules.match(/^ {4}\('/gm).length]);
  const parts = list.replaceAll('ML-DSA-87', '');
  const each = (phrase, value) => assert.deepEqual(stated(parts, phrase), [value], phrase);
  each('# cases of the log time vector', size('log-time-coverage'));
  for (const [title, name] of [['stored record proof', 'log-record-older'],
    ['covered record form', 'covered-record-form'], ['record reader boundary', 'record-reader-boundaries'],
    ['record form boundary', 'record-form-boundaries'], ['small tree', 'log-older-proof-small-trees'],
    ['artifact form', 'log-proof-artifact-forms'], ['CBOR head', 'source-v6-cbor-head-forms'],
    ['token chain', 'timestamp-token-chain'], ['chain of three', 'timestamp-token-chain-of-three'], ['support list length', 'support-list-length'], ['log key end', 'log-time-after-key-end'], ['log key end pair', 'log-key-end-rule-pairs'], ['stored proof revocation', 'stored-proof-revocations'],
    ['caller rule order', 'caller-rule-order'], ['caller rule pair', 'caller-rule-pairs'], ['JWS signature', 'jws-signature-at-a-validation-time'],
    ['JWS verification', 'jws-verification'], ['JWS beside RSA token', 'jws-signature-beside-the-rsa-token'],
    ['checkpoint size', 'log-checkpoint-size-digits'], ['operation record', 'operation-record-content'],
    ['signature equation', 'ed25519-signature-equation'], ['accepted key', 'ed25519-public-key-accepted'],
    ['identity key', 'ed25519-identity-key'],
    ['validation time', 'classical-evidence-at-a-validation-time'],
    ['RSA certificate validity', 'rsa-timestamp-certificate-validity'],
    ['no revocation extension', 'timestamp-certificate-no-revocation-extension'],
    ['revoked certificate', 'timestamp-certificate-revoked'], ['revocation key', 'timestamp-revocation-keys'], ['revocation fact form', 'revocation-fact-forms'], ['validation time form', 'validation-time-forms'],['signer certificate', 'timestamp-signer-certificate'],
    ['certificate purpose', 'timestamp-certificate-purpose'], ['certificate form', 'timestamp-certificate-form'],
    ['RSA root form', 'rsa-timestamp-root-form'], ['RSA key exponent', 'rsa-timestamp-key-exponent'], ['critical extension', 'timestamp-certificate-critical-extension'],
    ['key usage', 'timestamp-certificate-key-usage'], ['key usage encoding', 'timestamp-key-usage-encoding'],
    ['token version', 'timestamp-token-versions'], ['token value', 'timestamp-token-values'],
    ['signed attribute', 'timestamp-signed-attributes'],
    ['RSA response', 'rsa-timestamp-response']])
    each(`# of the ${title} vector`, size(name));
  // With the tokens of the token fields vector as chains of one
  each('# of the token limit vector', size('timestamp-token-not-read') + size('timestamp-token-fields'));
  assert.deepEqual(stated(parts, 'the # and # results in `cases`'),
    ['first-token-renewal', 'log-checkpoint-coverage'].map(name => vectorOf(name).cases.length));
  const {rawKey, syntheticCoseKey, syntheticSignature} = vectorOf('ed25519-key-admission');
  each('# of the key admission vector', [rawKey, syntheticCoseKey, syntheticSignature]
    .reduce((sum, group) => sum + Object.keys(group).length, 0));
  each('# of the key boundary vector', size('ed25519-public-key-boundary'));
  // Every number of the list, so that a wrong one that has no line above changes the sum
  const vectors = /two form vectors and six log vectors|in nine vectors/g;
  const numbers = parts.replace(vectors, '').match(/\b\d+\b|\bnine and twelve\b/g);
  assert.equal(numbers.flatMap(word => word.split(' and ')).reduce((sum, word) => sum + numberOf(word), 0), total);
});

test('the README states the counts of its vectors', () => {
  const rejected = Object.values(vectorOf('input-form-rejections')).filter(Array.isArray).flat();
  const limits = Object.values(vectorOf('accepted-input-limits')).filter(Array.isArray).flat();
  const kept = list => count(list, ({result}) => result === 'accepted');
  const compared = (phrase, ...values) => assert.deepEqual(stated(files.readme, phrase), values, phrase);
  compared('holds # inputs that the reference modules', rejected.length - kept(rejected));
  compared('each with the name of its rule, and # accepted inputs', kept(rejected));
  compared('the opposite side: # accepted inputs', kept(limits));
  compared('and # refused inputs next to a limit', limits.length - kept(limits));
  compared('fixes # raw-byte cases', vectorOf('source-v6-cose-args-parameter-conditional').cases.length);
  compared('# excluded parent/child pairs out of # possible', vectorOf('source-v6-ml-dsa-example').excludedPairs.length,
    vectorOf('source-v6-ml-dsa-example').possiblePairs);
  compared('lists # results of earlier vectors that this rule changes',
    vectorOf('timestamp-certificate-critical-extension').superseded.length);
  {
    const {keys} = vectorOf('ed25519-public-key-accepted');
    compared('adds # keys that a simplified check can refuse, # of them of mixed order',
      keys.length, count(keys, ({order}) => order === 'mixed'));
  }
  const reader = text('tools/second-reader/compare.py');
  const compares = new Set([...reader.matchAll(/^(?:    |GROUPS\[)'([\w-]+)\.json'(?:: \(|\] = )/gm)].map(([, name]) => name));
  compared('compares its results with # of the vectors', compares.size);
});
