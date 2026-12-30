import assert from 'node:assert/strict';
import {X509Certificate, createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {checkFixedToken, elements, isBefore, latestTime, withinValidity}
  from './fixed-timestamp-token.mjs';
import {partsOfFirst, resultByRules} from './caller-rule-pairs.mjs';
import {jwsSignatureAt, renewalContents} from './jws-signature.mjs';
import {freezeSyntheticOuterEvidence, restoreSyntheticOuterEvidence} from './outer-evidence.mjs';
import {readRsaResponse} from './rsa-timestamp-response.mjs';
import {earliest, endOf, firstTokenAt, needsNoRenewal, readFirst, rsaRoot, rsaRootOf, snapshot} from './timed-callers.mjs';
import {chainInput, revocationInput, tokenChain} from './token-chain.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('first-token-renewal.json');
const form = load('timestamp-token-form.json');
const timed = load('classical-evidence-at-a-validation-time.json');
const revoked = load('timestamp-certificate-revoked.json');
const validity = load('timestamp-certificate-validity.json');
const rsaValidity = load('rsa-timestamp-certificate-validity.json');
const ruleOrder = load('caller-rule-order.json');
const jwsTimed = load('jws-signature-at-a-validation-time.json');
const besideRsa = load('jws-signature-beside-the-rsa-token.json');
const recordForm = load('covered-record-form.json');
const responses = load('optional-jws-response.json');
const later = load('later-timestamp.json');
const jwsVector = load('optional-jws.json');
const base64 = value => Buffer.from(value, 'base64');
const digest = (algorithm, value) => createHash(algorithm).update(value).digest('hex');
const anchor = base64(vector.trustAnchorDerBase64);
const jwsKey = Buffer.from(jwsVector.publicKeySpkiDerHex, 'hex');
const coveredBytes = name => base64(vector.covered[name].bytesBase64);
const utc = text => Date.parse(text.replace(
  /^(\d{4})(\d\d)(\d\d)(\d\d)(\d\d)(\d\d)Z$/, '$1-$2-$3T$4:$5:$6Z'));

const contents = bytes => renewalContents(bytes, snapshot);

function readRenewal(name) {
  if (name === 'later-timestamp.json') {
    readRsaResponse({response: base64(later.laterResponseDerBase64),
      request: base64(later.laterRequestDerBase64), covered: snapshot, root: rsaRoot.raw});
    return {postQuantum: false, latest: null, within: false, held: contents(snapshot)};
  }
  const late = form.renewals[name];
  const other = validity.otherTokens.find(({id}) => id === name);
  const formed = recordForm.renewal.find(({id}) => id === name);
  const token = late ?? other?.token ?? formed?.token ?? vector.tokens[name];
  const bytes = formed ? base64(formed.recordBase64) :
    coveredBytes(late ? 'snapshotAndRoot' : token.covered);
  const root = late ? base64(form.trustAnchorDerBase64) :
    other ? base64(validity.certificates[other.certificates].rootDerBase64) :
      formed ? base64(recordForm.trustAnchorDerBase64) : anchor;
  const time = checkFixedToken(base64(token.tokenDerBase64), bytes, root);
  return {postQuantum: true, latest: latestTime(time), within: withinValidity(time),
    held: contents(bytes)};
}

// A renewal must come before the end of every certificate of the token that it renews.
const beforeEnds = (latest, certificates) =>
  certificates.every(certificate => isBefore(latest, endOf(certificate)));

// Example caller. The first token holds two RSA signatures, on the token and on
// the TSA certificate. Both keep counting only through one renewal that covers
// the exact snapshot and the root, before the deadline and before the end of the TSA
// certificate and of the root. The first token and the renewal must each be from the
// validity period of their own certificates.
const firstToken = (name, deadline = vector.timestampDeadline) =>
  renewedFirstToken(rsaRoot, name === null ? null : readRenewal(name), deadline);

function renewedFirstToken(root, renewed, deadline = vector.timestampDeadline, read = readFirst) {
  const outer = restoreSyntheticOuterEvidence(snapshot);
  const first = read(outer, root);
  if (!withinValidity(first)) return 'first-token-outside-its-certificates';
  if (renewed === null) return 'no-renewal';
  const {postQuantum, latest, within, held} = renewed;
  if (!postQuantum) return 'renewal-not-post-quantum';
  if (!isBefore(latest, deadline) || !beforeEnds(latest, [first.signer, root]))
    return 'renewal-too-late';
  if (!within) return 'renewal-outside-its-certificates';
  if (!held.snapshot?.equals(snapshot)) return 'snapshot-not-covered';
  if (!held.root?.equals(root.raw)) return 'root-not-covered';
  return 'counts';
}

// The JWS signature needs its own coverage before the earlier tier A deadline,
// over bytes that also hold its public key. The RSA token gives no time for it.
const jwsSignature = (name, deadline) =>
  name === null ? 'does-not-count' : jwsCounts(readRenewal(name), deadline);

function jwsCounts({latest, within, held}, deadline = vector.jwsDeadline) {
  return isBefore(latest, deadline) && within &&
    held.snapshot?.equals(snapshot) && held.jwsKey?.equals(jwsKey) ? 'counts' : 'does-not-count';
}

test('the first token and its TSA certificate verify under the RSA test root', () => {
  const outer = restoreSyntheticOuterEvidence(snapshot);
  const response = Buffer.from(outer.timestampResponseDerBytes());
  const covered = Buffer.from(outer.compactJwsBytes());
  const request = Buffer.from(outer.timestampRequestDerBytes());
  const first = readFirst(outer);
  assert(first.genTimeMicros < BigInt(Date.parse(vector.jwsDeadline)) * 1000n);
  assert.deepEqual(first.signer.raw, new X509Certificate(responses.testLeafPem).raw);
  assert.deepEqual(first.signature, coveredBytes('signatureOnly'));
  const changed = Buffer.from(response);
  changed[changed.length - 1] ^= 1;
  const given = {response, request, covered, root: rsaRoot.raw};
  assert.throws(() => readRsaResponse({...given, response: changed}), {message: 'signature'});
  assert.throws(() => readRsaResponse({...given,
    root: new X509Certificate(responses.otherTestRootPem).raw}), {message: 'certificate-chain'});
  const otherJws = Buffer.from(covered);
  otherJws[0] ^= 1;
  assert.throws(() => readRsaResponse({...given, covered: otherJws}), {message: 'imprint'});
});

test('the snapshot holds the TSA certificate but neither the root nor the JWS key', () => {
  const outer = restoreSyntheticOuterEvidence(snapshot);
  const fields = [outer.compactJwsBytes(), outer.timestampRequestDerBytes(),
    outer.timestampResponseDerBytes(), outer.unverifiedLogArtifactBytes()].map(Buffer.from);
  assert(fields.some(field => field.includes(new X509Certificate(responses.testLeafPem).raw)));
  for (const absent of [rsaRoot.raw, jwsKey, jwsKey.subarray(-32)])
    assert.equal(fields.some(field => field.includes(absent)), false);
});

test('every renewal token is valid for its covered bytes', () => {
  for (const [name, item] of Object.entries(vector.covered)) {
    assert.equal(coveredBytes(name).length, item.bytes, name);
    assert.equal(digest('sha512', coveredBytes(name)), item.sha512, name);
  }
  const generated = Date.parse(vector.generatedAt);
  for (const [name, token] of Object.entries(vector.tokens)) {
    const bytes = base64(token.tokenDerBase64);
    assert.equal(digest('sha256', bytes), token.tokenDerSha256, name);
    const {genTime} = checkFixedToken(bytes, coveredBytes(token.covered), anchor);
    assert.equal(genTime, token.genTime, name);
    assert.equal(utc(genTime) === generated, !vector.syntheticGenTimes.includes(name), name);
  }
  assert(generated > Date.parse(vector.jwsDeadline));
});

test('the first token counts only through a complete and timely renewal', async context => {
  for (const item of vector.cases)
    await context.test(item.id, () => assert.deepEqual({firstToken: firstToken(item.renewal),
      jwsSignature: jwsSignature(item.renewal)},
    {firstToken: item.firstToken, jwsSignature: item.jwsSignature}));
});

test('the first token counts at a validation time alone or through its whole chain', async context => {
  const named = Object.fromEntries(Object.keys(vector.covered).map(name => [name, coveredBytes(name)]));
  for (const {id, validationTime, deadline, evidence, expected} of timed.firstToken)
    await context.test(id, () => assert.equal(
      firstTokenAt(validationTime, chainInput(timed, evidence, named), deadline), expected));
});

test('a revoked certificate decides on the first token or on its renewal', async context => {
  const named = {snapshotAndRoot: coveredBytes('snapshotAndRoot')};
  for (const {id, validationTime, evidence, revocations, expected} of revoked.firstToken)
    await context.test(id, () => assert.equal(firstTokenAt(validationTime,
      chainInput(revoked, evidence, named), undefined, revocationInput(revoked, revocations)), expected));
});

test('the JWS signature and the first token each have a result at a validation time', async context => {
  assert.deepEqual([jwsTimed.jwsDeadline, jwsTimed.timestampDeadline], [vector.jwsDeadline, vector.timestampDeadline]);
  const named = Object.fromEntries(Object.keys(vector.covered).map(name => [name, coveredBytes(name)]));
  for (const {id, validationTime, evidence, revocations, rsaRoot: name = 'stored', expected} of jwsTimed.cases)
    await context.test(id, () => {
      const input = chainInput(jwsTimed, evidence, named), facts = revocationInput(jwsTimed, revocations);
      assert.deepEqual({jwsSignature: jwsSignatureAt({snapshot, jwsKey, evidence: input,
          validationTime, revocations: facts, deadline: jwsTimed.jwsDeadline}),
        firstToken: firstTokenAt(validationTime, input, undefined, facts, rsaRootOf(name))}, expected);
    });
});

test('the JWS and RSA renewals read the actual record bytes', async context => {
  const named = Object.fromEntries(Object.keys(vector.covered).map(name => [name, coveredBytes(name)]));
  const admitted = jwsTimed.cases.find(({id}) => id === 'with-the-jws-key');
  const other = chainInput(jwsTimed, admitted.evidence, named).record;
  for (const name of ['another-snapshot', 'without-the-jws-key', 'snapshot-alone']) {
    const {validationTime, evidence, expected} = jwsTimed.cases.find(({id}) => id === name);
    const input = chainInput(jwsTimed, evidence, named);
    const record = Buffer.from(input.record);
    for (const key of ['buffer', 'byteOffset', 'byteLength'])
      Object.defineProperty(record, key, {value: other[key]});
    const shadowed = {...input, record};
    await context.test(name, () => assert.deepEqual({
      jwsSignature: jwsSignatureAt({snapshot, jwsKey, evidence: shadowed, validationTime,
        deadline: jwsTimed.jwsDeadline}),
      firstToken: firstTokenAt(validationTime, shadowed),
    }, expected));
  }
});

test('the JWS signature counts whatever the RSA token beside it is', async context => {
  assert.deepEqual([besideRsa.jwsDeadline, besideRsa.timestampDeadline], [vector.jwsDeadline, vector.timestampDeadline]);
  for (const {id, validationTime, snapshot: name, testDeadline, evidence, rsaTokenIsValid, expected} of besideRsa.cases)
    await context.test(id, () => {
      const stored = base64(besideRsa.snapshotsBase64[name]), input = chainInput(besideRsa, evidence, {});
      const response = () => readFirst(restoreSyntheticOuterEvidence(stored));
      const jwsResult = jwsSignatureAt({snapshot: stored, jwsKey, evidence: input, validationTime,
        deadline: testDeadline ?? besideRsa.jwsDeadline});
      assert.equal(jwsResult, expected.jwsSignature);
      if (rsaTokenIsValid) response();
      else assert.throws(response, {message: expected.firstToken});
      const rsaResult = () => firstTokenAt(validationTime, input, undefined, undefined, rsaRoot, readFirst, stored);
      if (rsaTokenIsValid) assert.equal(rsaResult(), expected.firstToken);
      else assert.throws(rsaResult, {message: expected.firstToken});
    });
});

test('the changed RSA responses differ from the stored one as the cases say', () => {
  const responseOf = name => JSON.parse(base64(besideRsa.snapshotsBase64[name])).timestampResponseDerBase64;
  const stored = base64(responseOf('original'));
  assert.deepEqual(stored, base64(JSON.parse(snapshot).timestampResponseDerBase64));
  const signer = new X509Certificate(responses.testLeafPem);
  for (const {id, snapshot: name, testDeadline, evidence, rsaTokenIsValid} of besideRsa.cases) {
    assert.equal(rsaTokenIsValid, name === 'original', id);
    const changed = base64(responseOf(name)), {genTime} = besideRsa.tokens[evidence.chain[0].token];
    if (name.startsWith('time-')) assert.equal(changed.includes('20261127013340Z'), false, id);
    if (name === 'tsa-certificate-ended') {
      assert(stored.includes('361124013333Z') && !changed.includes('361124013333Z'));
      assert(changed.includes('261130000000Z') && Date.parse('2026-11-30T00:00:00Z') < utc(genTime));
    }
    // The test deadline is after the end of the TSA certificate, so a caller that used that end is seen.
    if (testDeadline) {
      assert(Date.parse(signer.validTo) < Date.parse(testDeadline));
      assert(Math.abs(utc(genTime) - Date.parse(signer.validTo)) <= 1000, id);
    }
  }
});

test('the vector states the time and the ends of the RSA token', () => {
  const outer = restoreSyntheticOuterEvidence(snapshot);
  const first = readFirst(outer);
  const {genTime, signerNotAfter, rootNotAfter} = timed.firstTokenPeriod;
  assert.equal(micros(genTime), first.genTimeMicros);
  assert.deepEqual([signerNotAfter, rootNotAfter].map(Date.parse),
    [first.signer, rsaRoot].map(({validTo}) => Date.parse(validTo)));
  assert.equal(timed.timestampDeadline, vector.timestampDeadline);
  assert.equal(BigInt(Date.parse(revoked.firstTokenLatest)) * 1000n, first.latest);
});

// The RSA root of the vectors ends first, so other certificates show both orders.
test('the first of the two certificate ends decides, in either order', () => {
  const [early, late] = ['short-root', 'short'].map(name =>
    new X509Certificate(base64(validity.certificates[name].rootDerBase64)));
  const end = Date.parse(early.validTo);
  assert(end < Date.parse(late.validTo));
  for (const certificates of [[early, late], [late, early]]) {
    assert.equal(needsNoRenewal(end, '2050-01-01T00:00:00Z', certificates), true);
    assert.equal(needsNoRenewal(end + 1000, '2050-01-01T00:00:00Z', certificates), false);
    assert.equal(earliest(['2050-01-01T00:00:00Z', ...certificates.map(endOf)]), endOf(early));
  }
});

test('another valid first transaction restores the same JWS from a different snapshot', () => {
  const other = contents(coveredBytes('otherSnapshot')).snapshot;
  assert.notDeepEqual(other, snapshot);
  const outer = restoreSyntheticOuterEvidence(other);
  const jws = Buffer.from(outer.compactJwsBytes());
  assert.equal(jws.toString('ascii'), jwsVector.compactAscii);
  readFirst(outer);
});

test('time alone keeps the renewal from covering the JWS signature', () => {
  const afterRenewal = vector.timestampDeadline;
  assert.equal(jwsSignature('renewalWithJwsKey', afterRenewal), 'counts');
  assert.equal(jwsSignature('renewal', afterRenewal), 'does-not-count');
});

test('only a record that all JSON parsers read alike renews the first token', async context => {
  for (const {id, expected} of recordForm.renewal)
    await context.test(id, () => assert.deepEqual([firstToken(id), jwsSignature(id)],
      expected === 'covers' ? ['counts', 'counts'] : ['snapshot-not-covered', 'does-not-count']));
});

test('the RSA second token gives no post-quantum time', () => {
  const {postQuantum, latest} = readRenewal('later-timestamp.json');
  assert.equal(postQuantum, false);
  assert.equal(latest, null);
  assert.equal(firstToken('later-timestamp.json', '2040-01-01T00:00:00Z'), 'renewal-not-post-quantum');
});

test('a renewal must be earlier than the end of the TSA certificate and of the root', () => {
  assert.equal(rsaRoot.validTo, 'Nov 24 01:33:17 2036 GMT');
  assert.equal(new X509Certificate(responses.testLeafPem).validTo, 'Nov 24 01:33:33 2036 GMT');
  const deadline = '2040-01-01T00:00:00Z';
  assert.equal(firstToken('renewal-before-root-end', deadline), 'counts');
  assert.equal(firstToken('renewal-at-root-end', deadline), 'renewal-too-late');
  assert.equal(firstToken('renewal-between-the-ends', deadline), 'renewal-too-late');
  assert.equal(firstToken('renewal-at-certificate-end', deadline), 'renewal-too-late');
  assert.equal(firstToken('beforeCertificateEnd', deadline), 'renewal-too-late');
  assert.equal(firstToken('atCertificateEnd', deadline), 'renewal-too-late');
});

// The RSA root ends first, so no renewal shows that the end of the TSA certificate counts too.
test('the end of each certificate stops a renewal, in either order', () => {
  const [early, late] = ['short-root', 'short'].map(name =>
    new X509Certificate(base64(validity.certificates[name].rootDerBase64)));
  const end = BigInt(Date.parse(early.validTo)) * 1000n;
  assert(Date.parse(early.validTo) < Date.parse(late.validTo));
  for (const certificates of [[early, late], [late, early]]) {
    assert.equal(beforeEnds(end - 1n, certificates), true);
    assert.equal(beforeEnds(end, certificates), false);
  }
});

test('a renewal must be from the validity period of its own certificates', () => {
  for (const name of ['beforeCertificateEnd', 'atCertificateEnd'])
    assert.equal(readRenewal(name).within, false, name);
  assert.equal(firstToken('renewal-with-jws-key'), 'renewal-outside-its-certificates');
  assert.equal(jwsSignature('renewal-with-jws-key'), 'does-not-count');
});

test('the first token itself is from the validity period of its RSA certificates', () => {
  const first = readFirst(restoreSyntheticOuterEvidence(snapshot));
  assert.equal(withinValidity(first), true);
  assert.equal(first.genTimeMicros + first.accuracyMicros, first.latest);
});

const micros = text => BigInt(Date.parse(text)) * 1000n;
const period = ([notBefore, notAfter]) => ({notBefore: micros(notBefore), notAfter: micros(notAfter)});

test('the reader returns the validity periods of the TSA certificate and of each root', async context => {
  for (const [name, stated] of Object.entries(rsaValidity.rootPeriods))
    await context.test(name, () => {
      const {signer, validity: found} = readFirst(restoreSyntheticOuterEvidence(snapshot), rsaRootOf(name));
      assert.deepEqual(found, [rsaValidity.certificatePeriods.rsa, stated].map(period));
      assert.deepEqual(signer.raw, base64(rsaValidity.certificatesDerBase64.rsa));
    });
});

test('the first token counts only if it is from the validity period of both RSA certificates', async context => {
  const named = {snapshotAndRoot: coveredBytes('snapshotAndRoot')};
  for (const {id, rsaRoot: name, validationTime, evidence, revocations, expected} of rsaValidity.cases)
    await context.test(id, () => assert.equal(firstTokenAt(validationTime,
      chainInput(rsaValidity, evidence, named), undefined, revocationInput(rsaValidity, revocations),
      rsaRootOf(name)), expected));
});

// The renewal of a case whose vector has its record, its token and the root of the token.
function readRenewalOf(source, {record, token}) {
  const bytes = source.recordsBase64[record] ? base64(source.recordsBase64[record]) : coveredBytes(record);
  const time = checkFixedToken(base64(source.tokens[token].tokenDerBase64), bytes, base64(source.rootsDerBase64.root));
  return {postQuantum: true, latest: latestTime(time), within: withinValidity(time), held: contents(bytes)};
}

test('the caller without a validation time applies the same rule to the first token', async context => {
  for (const {id, rsaRoot: name, renewal, expected} of rsaValidity.withoutValidationTime)
    await context.test(id, () => {
      let renewed = null;
      if (typeof renewal === 'string') renewed = readRenewal(renewal);
      else if (renewal) renewed = readRenewalOf(rsaValidity, renewal);
      assert.equal(renewedFirstToken(rsaRootOf(name), renewed), expected);
    });
});

test('the first rule that fails gives the result of the RSA token', async context => {
  const named = Object.fromEntries(Object.keys(vector.covered).map(name => [name, coveredBytes(name)]));
  for (const {id, rsaRoot: name, validationTime, evidence, revocations, expected} of ruleOrder.firstToken)
    await context.test(id, () => assert.equal(firstTokenAt(validationTime,
      chainInput(ruleOrder, evidence, named), undefined, revocationInput(ruleOrder, revocations),
      rsaRootOf(name)), expected));
  for (const {id, rsaRoot: name, renewal, expected} of ruleOrder.olderCaller)
    await context.test(id, () => assert.equal(
      renewedFirstToken(rsaRootOf(name), readRenewalOf(ruleOrder, renewal)), expected));
});

test('the JWS signature counts only through a renewal of this snapshot from within its certificates', async context => {
  for (const {id, renewal, expected} of ruleOrder.jwsSignature)
    await context.test(id, () => assert.equal(jwsCounts(readRenewalOf(ruleOrder, renewal)), expected));
});

// A response under a TSA certificate with another period needs a new RSA signature, so here only
// the periods that the reader returns are others.
test('the rule holds for the period of the TSA certificate too', async context => {
  for (const {id, signerPeriod, rootPeriod, expected} of rsaValidity.periods)
    await context.test(id, () => {
      const read = (...given) => ({...readFirst(...given), validity: [signerPeriod, rootPeriod].map(period)});
      const results = [firstTokenAt('2026-12-01T00:00:00Z', undefined, undefined, undefined, rsaRoot, read),
        renewedFirstToken(rsaRoot, null, undefined, read)];
      const outside = 'first-token-outside-its-certificates';
      assert.deepEqual(results, expected ? ['counts', 'no-renewal'] : [outside, outside]);
    });
});

// The time of a token is signed too, so here only the time that the reader returns is another one. The latest
// time of the first renewal token is a whole second in one case and one microsecond less in the other.
test('the caller and its rules compare the time of the RSA token to the microsecond', async context => {
  const stored = readFirst(restoreSyntheticOuterEvidence(snapshot));
  const results = (genTimeMicros, validationTime, chain) => {
    const first = {...stored, genTimeMicros, latest: genTimeMicros + 1000000n};
    return [firstTokenAt(validationTime, chain, undefined, undefined, rsaRoot, () => first),
      resultByRules('rsaToken', {parts: partsOfFirst(first, rsaRoot)}, {validationTime, evidence: chain}, [])];
  };
  const others = [['2026-12-01T00:00:00Z', undefined, micros('2026-12-01T00:00:00Z'), 'before-the-first-token']];
  for (const name of ['renewed-at-the-same-time', 'renewal-one-microsecond-before-the-first-token']) {
    const {validationTime, evidence} = timed.firstToken.find(({id}) => id === name);
    const chain = chainInput(timed, evidence, {snapshotAndRoot: coveredBytes('snapshotAndRoot')});
    const {latest} = tokenChain({...chain, validationTime, deadline: timed.timestampDeadline});
    others.push([validationTime, chain, latest, 'earlier-than-the-first-token']);
  }
  assert.deepEqual(others.map(([, , time]) => time % 1000n), [0n, 0n, 999n]);
  for (const later of [-1n, 0n, 1n, 400n, 999n, 1000n])
    await context.test(`${later} microseconds after the other time`, () => {
      for (const [validationTime, chain, time, refused] of others) {
        const expected = later > 0n ? refused : 'counts';
        assert.deepEqual(results(time + later, validationTime, chain), [expected, expected]);
      }
    });
});

test('the validity vector changes only the two times of the RSA root and has valid renewals', () => {
  assert.deepEqual([rsaValidity.issuedByTsa, rsaValidity.timesAreSynthetic], [false, true]);
  // Everything in the certificate but the validity period, the fifth of the signed fields
  const kept = bytes => {
    const [signed, ...rest] = elements(elements(bytes)[0].content);
    return [...elements(signed.content).toSpliced(4, 1), ...rest].map(({raw}) => raw);
  };
  for (const name of Object.keys(rsaValidity.rsaRootsDerBase64))
    assert.deepEqual(kept(rsaRootOf(name).raw), kept(rsaRoot.raw), name);
  for (const [name, {genTime, tokenDerSha256, tokenDerBase64, record}] of Object.entries(rsaValidity.tokens)) {
    const bytes = base64(tokenDerBase64);
    assert.equal(digest('sha256', bytes), tokenDerSha256, name);
    const covered = record === 'snapshotAndRoot' ? coveredBytes(record) : base64(rsaValidity.recordsBase64[record]);
    const time = checkFixedToken(bytes, covered, base64(rsaValidity.rootsDerBase64.root));
    assert.equal(time.genTime, genTime, name);
    assert.equal(withinValidity(time), true, name);
  }
});

test('a TSA certificate exchanged in the snapshot breaks the renewal, and only the identifier in the RSA token', () => {
  const outer = restoreSyntheticOuterEvidence(snapshot);
  const response = base64(responses.essCertIdMismatchResponseDerBase64);
  const jws = Buffer.from(outer.compactJwsBytes());
  const [first, other] = [responses.testLeafPem, responses.sameKeyAlternateTestLeafPem]
    .map(pem => new X509Certificate(pem).raw);
  assert.deepEqual([first, other].map(raw => response.includes(raw)), [false, true]);
  const exchanged = freezeSyntheticOuterEvidence(jws, outer.timestampRequestDerBytes())
    .withTimestampResponse(response).withUnverifiedLogArtifact(outer.unverifiedLogArtifactBytes());
  assert.throws(() => readFirst(exchanged), {message: 'certificate-identifier'});
  const record = JSON.parse(coveredBytes('snapshotAndRoot'));
  assert.deepEqual(Buffer.from(JSON.stringify(record)), coveredBytes('snapshotAndRoot'));
  record.outerSnapshotBase64 = Buffer.from(exchanged.serializeBytes()).toString('base64');
  assert.throws(() => checkFixedToken(base64(vector.tokens.renewal.tokenDerBase64),
    Buffer.from(JSON.stringify(record)), anchor), /^AssertionError.*: message imprint/);
});

test('a relying party deadline and a changed covered byte change the result', () => {
  assert.equal(firstToken('renewalAtDeadline', '2027-03-15T00:00:01Z'), 'counts');
  assert.equal(firstToken('renewal', '2026-12-02T00:00:00Z'), 'renewal-too-late');
  const changed = coveredBytes('snapshotAndRoot');
  changed[changed.length - 1] ^= 1;
  assert.throws(() => checkFixedToken(base64(vector.tokens.renewal.tokenDerBase64),
    changed, anchor), /message imprint/);
});
