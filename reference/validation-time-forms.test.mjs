import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {jwsSignatureAt} from './jws-signature.mjs';
import {afterKeyEnd, evidenceBytes} from './log-key-end.mjs';
import {keyEndResult} from './log-key-end-combinations.mjs';
import {configured, coverage, coverageAt, vector as logTime} from './log-time.mjs';
import {countsAt, firstTokenAt, operationSignatureAt, verified} from './timed-callers.mjs';
import {chainInput, isValidationTime, revocationInput, revocationsAt, tokenChain} from './token-chain.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const load = name => JSON.parse(read(name));
const base64 = value => Buffer.from(value, 'base64');
const path = new URL('../vectors/validation-time-forms.json', import.meta.url);
const vector = JSON.parse(readFileSync(path));
const revoked = load('timestamp-certificate-revoked.json');
const timed = load('classical-evidence-at-a-validation-time.json');
const content = load('operation-record-content.json');
const jwsVerified = load('jws-verification.json');
const keyEnd = load('log-time-after-key-end.json');
const operation = read('operation-evidence.json');
const covered = (file, name) => ({[name]: base64(load(file).covered[name].bytesBase64)});
const snapshotAndRoot = covered('first-token-renewal.json', 'snapshotAndRoot');
const previousCheckpoint = covered('log-checkpoint-coverage.json', 'previousCheckpoint');

// planted are members that evidence must not bring along.
const inputOf = (vector, {evidence, planted}, named) => evidence && {...chainInput(vector, evidence, named), ...planted};
const chainResult = ({validationTime, evidence, revocations}) => tokenChain({validationTime,
  ...chainInput(revoked, evidence, {operation}), deadline: revoked.operationDeadline,
  revocations: revocationInput(revoked, revocations)}).result;
const callers = {
  'token-chain': chainResult,
  'rsa-token': item => firstTokenAt(item.validationTime, inputOf(timed, item, snapshotAndRoot)),
  'operation-signature': item => operationSignatureAt(item.validationTime, inputOf(content, item, {operation})),
  'checkpoint-signature': item =>
    countsAt(verified[item.signature], inputOf(timed, item, previousCheckpoint), item.validationTime),
  'jws-signature': item => jwsSignatureAt({
    snapshot: base64(jwsVerified.snapshotsBase64[item.snapshot]),
    jwsKey: Buffer.from(jwsVerified.keysSpkiDerHex[item.key], 'hex'),
    evidence: inputOf(jwsVerified, item, {}), validationTime: item.validationTime, deadline: jwsVerified.jwsDeadline}),
  'log-key-end': ({validationTime, evidence, proof, timeSource, planted}) => coverageAt(proof, configured(timeSource),
    validationTime, evidence && {...evidenceBytes(evidence), ...planted}).join(' '),
};

test('a validation time in another form gives the recorded result of each caller', async context => {
  for (const item of vector.cases)
    await context.test(item.id, () => assert.equal(callers[item.caller](item), item.expected));
});

test('a fact with a time of another form is a wrong form of the facts', async context => {
  for (const item of vector.facts)
    await context.test(item.id, () => assert.equal(chainResult(item), item.expected));
});

test('only a text in whole seconds of UTC that names a real time is a validation time', () => {
  for (const value of ['2027-01-01T00:00:00Z', '0000-02-29T00:00:00Z', '9999-12-31T23:59:59Z'])
    assert.equal(isValidationTime(value), true, value);
  for (const value of [undefined, null, {}, ['2027-01-01T00:00:00Z'], new Date(0), 0, '2027-02-29T00:00:00Z',
    new String('2027-01-01T00:00:00Z'), '+012027-01-01T00:00:00Z', '-000001-01-01T00:00:00Z'])
    assert.equal(isValidationTime(value), false, String(value));
  assert.deepEqual(tokenChain({}), {result: 'validation-time-form', latest: undefined, unread: false});
});

const FEW = ['stated', 'no-zone', 'no-such-day', 'fraction-half', 'number-2027', 'null', 'absent', 'no-evidence-too'];
const forms = {
  'token-chain': ['stated', 'year-0000', 'fraction-zero', 'fraction-half', 'one-microsecond', 'offset-zero',
    'offset-eight-hours', 'no-zone', 'date-only', 'space-for-t', 'lower-case-z', 'lower-case-t', 'hour-24',
    'no-such-day', 'leap-day-of-a-leap-year', 'leap-day-of-another-year', 'leap-second', 'one-digit-fields',
    'expanded-year', 'five-digit-year', 'non-ascii-digits', 'space-before', 'space-after', 'line-end-after', 'english-date', 'empty', 'text-2027', 'number-2027', 'null', 'true', 'list', 'absent',
    'wrong-facts-too'],
  'rsa-token': [...FEW, 'year-0000'],
  'operation-signature': [...FEW, 'year-0000'],
  'checkpoint-signature': [...FEW, 'year-0000'],
  'jws-signature': [...FEW, 'year-0000'],
  'log-key-end': [...FEW, 'no-end-of-trust'],
};

test('the vector states its inputs, has unique names and each form of each caller', () => {
  assert.deepEqual([vector.issuedByTsa, vector.timesAreSynthetic, vector.signaturesMadeForThisVector], [false, true, false]);
  for (const list of [vector.cases, vector.facts]) assert.equal(new Set(list.map(({id}) => id)).size, list.length);
  assert.deepEqual(vector.cases.map(({id}) => id).sort(),
    Object.entries(forms).flatMap(([caller, names]) => names.map(form => `${caller}-${form}`)).sort());
  for (const {id, caller} of vector.cases) assert(id.startsWith(caller + '-'), id);
  assert.deepEqual(vector.facts.map(({id}) => id), ['revoked-at-fraction-zero', 'revoked-at-offset-zero',
    'revoked-at-no-zone', 'revoked-at-lower-case-z', 'revoked-at-one-digit-fields', 'revoked-at-non-ascii-digits',
    'revoked-at-line-end-after', 'invalidity-date-lower-case-z', 'invalidity-date-one-digit-fields']);
  for (const item of vector.cases)
    assert.equal(Object.hasOwn(item, 'validationTime'), !item.id.endsWith('-absent'), item.id);
  assert(!/[^\x00-\x7f]/.test(readFileSync(path, 'utf8')), 'not ASCII');
});

test('the evidence and the time of each caller are those of a case of an earlier vector', () => {
  const named = (list, wanted) => list.find(({id}) => id === wanted);
  const checkpoints = named(timed.checkpoints, 'one-chain-for-each');
  const logKey = named(keyEnd.cases, 'checkpoint-covered');
  const earlier = {
    'token-chain': named(revoked.chains, 'no-facts'),
    'rsa-token': named(timed.firstToken, 'renewed'),
    'operation-signature': named(content.cases, 'stored-record'),
    'checkpoint-signature': {...checkpoints, evidence: checkpoints.previous},
    'jws-signature': named(jwsVerified.cases, 'original'),
    'log-key-end': logKey,
  };
  for (const item of vector.cases) {
    const {validationTime, evidence} = earlier[item.caller];
    assert.deepEqual(item.evidence, item.id.endsWith('-no-evidence-too') ? undefined : evidence, item.id);
    if (item.id.endsWith('-stated')) assert.equal(item.validationTime, validationTime, item.id);
  }
  for (const item of vector.facts) assert.deepEqual([item.validationTime, item.evidence],
    [earlier['token-chain'].validationTime, earlier['token-chain'].evidence], item.id);
});

const stated = caller => vector.cases.find(({id}) => id === `${caller}-stated`);
const WRONG = 'validation-time-form', NO_ZONE = '2027-09-01T00:00:00';

test('a Date object is no validation time for any caller', () => {
  for (const [caller, call] of Object.entries(callers)) {
    const item = stated(caller);
    assert.equal(call({...item, validationTime: new Date(item.validationTime)}), WRONG, caller);
  }
});

test('the form of the validation time comes before what else a caller reads', () => {
  const nothing = Buffer.alloc(0);
  assert.deepEqual([firstTokenAt(NO_ZONE, {record: nothing}, undefined, 7, nothing),
    operationSignatureAt(NO_ZONE, {record: nothing}, 7), countsAt(verified.previous, {record: nothing}, NO_ZONE),
    jwsSignatureAt({snapshot: nothing, jwsKey: nothing, evidence: {record: nothing}, validationTime: NO_ZONE})],
  [WRONG, WRONG, WRONG, WRONG]);
});

test('the combinations of a log keep a time of another type apart', () => {
  const pairs = load('log-key-end-rule-pairs.json'), time = '2027-06-01T00:00:00Z';
  const result = validationTime => keyEndResult(pairs, 'ordinary', {validationTime});
  assert.deepEqual([new String(time), time, NaN, undefined, 1n].map(result),
    [WRONG, 'counts', WRONG, 'no-validation-time', WRONG]);
});

test('a validation time or a deadline that comes with the evidence has no effect', () => {
  const ended = '2036-12-01T00:00:01Z';
  for (const [caller, call] of Object.entries(callers).filter(([name]) => name !== 'token-chain')) {
    const item = stated(caller), log = caller === 'log-key-end';
    const planted = {validationTime: item.validationTime, deadline: '2020-01-01T00:00:00Z'};
    assert.equal(call({...item, planted}), 'counts', caller);
    assert.equal(call({...item, planted, validationTime: undefined}), log ? 'no-validation-time' : WRONG, caller);
    assert.equal(call({...item, planted, validationTime: ended}),
      log ? 'token-chain certificates-ended' : 'certificates-ended', caller);
  }
});

test('revocationsAt throws for a validation time of another form, also without facts', () => {
  const own = {name: 'TypeError', message: 'The validation time of the revocations is not in whole seconds of UTC'};
  for (const value of [undefined, null, '', NO_ZONE, new Date(0)])
    for (const facts of [undefined, [], [{}]])
      assert.throws(() => revocationsAt(value, facts), own, `${String(value)} ${JSON.stringify(facts)}`);
  assert.deepEqual(revocationsAt('2027-09-01T00:00:00Z', []), []);
});

test('coverage and afterKeyEnd called directly refuse another form before their other rules', () => {
  const {proof, timeSource} = stated('log-key-end'), source = configured(timeSource);
  for (const value of [null, '', NO_ZONE, new Date(0)])
    for (const given of [source, null]) assert.equal(coverage(proof, given, value), WRONG, String(value));
  // Without a time the default is used.
  assert.equal(coverage(proof, null), 'not-a-time-source');
  assert.equal(coverage(proof, source), coverage(proof, source, logTime.verificationTime));
  for (const trustedUntil of [undefined, timeSource.trustedUntil])
    for (const value of [NO_ZONE, null]) assert.deepEqual(afterKeyEnd({}, trustedUntil, value), [WRONG]);
  // The policy of a log proof has no time before 1970, although such a time has the form.
  assert.equal(coverage(proof, source, '1969-12-31T23:59:59Z'), 'proof-refused');
});

// An object whose members count how often they are read.
const counted = (object, reads, path) => Object.defineProperties({}, Object.fromEntries(Object.keys(object).map(name =>
  [name, {enumerable: true, get() {
    reads[path + name] = (reads[path + name] ?? 0) + 1;
    return object[name];
  }}])));
const countedEvidence = (evidence, reads) => counted({...evidence,
  chain: evidence.chain.map((link, index) => counted(link, reads, `chain[${index}].`))}, reads, '');

test('each caller reads each member of the evidence once', () => {
  const rsa = stated('rsa-token'), operationItem = stated('operation-signature');
  const checkpoint = stated('checkpoint-signature'), jwsItem = stated('jws-signature'), logKey = stated('log-key-end');
  const renewedCheckpoint = timed.checkpoints.find(({id}) => id === 'one-chain-for-each').previous;
  const calls = {
    'token-chain': read => {
      const item = stated('token-chain');
      return tokenChain({...read(chainInput(revoked, item.evidence, {operation})),
        validationTime: item.validationTime, deadline: revoked.operationDeadline}).result;
    },
    'rsa-token': read => firstTokenAt(rsa.validationTime, read(inputOf(timed, rsa, snapshotAndRoot))),
    'operation-signature': read => operationSignatureAt(operationItem.validationTime,
      read(inputOf(content, operationItem, {operation}))),
    'checkpoint-signature': read => countsAt(verified[checkpoint.signature],
      read(inputOf(timed, {...checkpoint, evidence: renewedCheckpoint}, previousCheckpoint)), checkpoint.validationTime),
    'jws-signature': read => jwsSignatureAt({
      snapshot: base64(jwsVerified.snapshotsBase64[jwsItem.snapshot]),
      jwsKey: Buffer.from(jwsVerified.keysSpkiDerHex[jwsItem.key], 'hex'),
      evidence: read(inputOf(jwsVerified, jwsItem, {})), validationTime: jwsItem.validationTime,
      deadline: jwsVerified.jwsDeadline}),
    'log-key-end': read => coverageAt(logKey.proof, configured(logKey.timeSource), logKey.validationTime,
      read(evidenceBytes(logKey.evidence))).join(' '),
  };
  for (const [caller, call] of Object.entries(calls)) {
    const reads = {};
    assert.equal(call(evidence => countedEvidence(evidence, reads)), call(evidence => evidence), caller);
    assert.deepEqual(Object.entries(reads).filter(([, count]) => count !== 1), [], caller);
    assert(Object.keys(reads).length > 2, caller);
  }
});

test('a time without a zone does not depend on the time zone of the machine', async context => {
  const REVOKED = '2027-01-01T00:00:00Z', logKey = stated('log-key-end');
  const HOUR = 3600_000, GENTIME = '2026-12-01T00:00:00Z';
  // Three hours after each limit: the deadline of the RSA token, the end of trust in the log key, the end of
  // the certificates of the last token and a revocation without a reason. Then three hours before the genTime
  // of the last token.
  const times = [...[timed.timestampDeadline, logKey.timeSource.trustedUntil, '2036-12-01T00:00:00Z', REVOKED]
    .map(limit => Date.parse(limit) + 3 * HOUR), Date.parse(GENTIME) - 3 * HOUR]
    .map(time => new Date(time).toISOString().slice(0, 19) + 'Z');
  assert.equal(times[0], '2027-03-15T03:00:00Z');
  const results = ['no-renewal', 'log-key-ended', 'certificates-ended', 'not-renewed-before-revocation',
    'before-the-last-token'];
  const url = name => JSON.stringify(new URL(name, import.meta.url).href);
  const given = {times, logKey, evidence: stated('token-chain').evidence,
    facts: [{certificate: 'first', revokedAt: REVOKED}]};
  // The offsets are those of January 1, 2027, in minutes.
  for (const [TZ, offset] of [['UTC', 0], ['Pacific/Kiritimati', -840], ['America/Los_Angeles', 480]])
    await context.test(TZ, () => {
      // Setting TZ again makes Node.js read the zone on every system.
      const code = `import {readFileSync} from 'node:fs';
        import {configured, coverageAt} from ${url('./log-time.mjs')};
        import {firstTokenAt} from ${url('./timed-callers.mjs')};
        import {chainInput, revocationInput, tokenChain} from ${url('./token-chain.mjs')};
        process.env.TZ = ${JSON.stringify(TZ)};
        const offset = new Date(Date.UTC(2027, 0, 1)).getTimezoneOffset();
        if (offset !== ${offset}) throw new Error('The zone is not in force: ' + offset);
        const vector = JSON.parse(readFileSync(new URL(${url('../vectors/timestamp-certificate-revoked.json')})));
        const operation = readFileSync(new URL(${url('../vectors/operation-evidence.json')}));
        const {times, logKey, evidence, facts} = ${JSON.stringify(given)};
        const chain = {...chainInput(vector, evidence, {operation}), deadline: vector.operationDeadline};
        const calls = [
          validationTime => firstTokenAt(validationTime),
          validationTime => coverageAt(logKey.proof, configured(logKey.timeSource), validationTime).join(' '),
          validationTime => tokenChain({...chain, validationTime}).result,
          validationTime => tokenChain({...chain, validationTime,
            revocations: revocationInput(vector, facts)}).result,
          validationTime => tokenChain({...chain, validationTime}).result];
        process.stdout.write(JSON.stringify(calls.map((call, index) =>
          [call(times[index].slice(0, -1)), call(times[index])])));`;
      const run = spawnSync(process.execPath, ['--input-type=module', '-e', code],
        {encoding: 'utf8', env: {...process.env, TZ}, timeout: 120_000});
      assert.equal(run.status, 0, run.stderr);
      assert.deepEqual(JSON.parse(run.stdout), results.map(result => [WRONG, result]));
    });
});

test('the builder of the vector gives the same bytes again', () => {
  const directory = mkdtempSync(join(tmpdir(), 'webauthn-validation-time-forms-'));
  try {
    const copy = join(directory, 'vector.json');
    const builder = fileURLToPath(new URL('../tools/build-validation-time-form-vectors.mjs', import.meta.url));
    const result = spawnSync(process.execPath, [builder, copy], {encoding: 'utf8', timeout: 120_000});
    assert.equal(result.status, 0, result.stderr);
    assert(readFileSync(copy).equals(readFileSync(path)), 'other bytes');
  } finally {
    rmSync(directory, {recursive: true, force: true, maxRetries: 10});
  }
});

test('a chain of two tokens reads each link and each trusted root once', () => {
  const chained = load('timestamp-token-chain.json');
  const item = chained.cases.find(({id}) => id === 'two-tokens');
  const input = chainInput(chained, {record: 'operation', ...item}, {operation});
  const reads = {};
  const count = (object, path) => counted(object, reads, path);
  const trusted = [...input.trusted];
  input.trusted.forEach((anchor, index) => Object.defineProperty(trusted, index, {get() {
    reads[`trusted[${index}]`] = (reads[`trusted[${index}]`] ?? 0) + 1;
    return anchor;
  }}));
  const given = count({...input, chain: input.chain.map((link, index) => count(link, `chain[${index}].`)), trusted,
    validationTime: item.validationTime, deadline: chained.classicalDeadline}, '');
  assert.equal(input.chain.length, 2);
  assert.equal(tokenChain(given).result, 'counts');
  assert.deepEqual(Object.entries(reads).filter(([, number]) => number !== 1), []);
  assert(reads['chain[1].record'] === 1 && reads['trusted[0]'] === 1);
});

test('a validation time of another form comes first, whatever else the input holds', () => {
  const refused = {result: 'validation-time-form', latest: undefined, unread: false};
  assert.deepEqual(tokenChain({validationTime: 'bad', chain: [null]}), refused);
  assert.deepEqual(tokenChain({validationTime: 'bad', get record() { throw new Error('read'); }}), refused);
  assert.equal(tokenChain({validationTime: '2027-09-01T00:00:00Z', revocations: 7, chain: [null]}).result,
    'revocation-form');
  assert.throws(() => tokenChain(null), TypeError);
});

test('a deadline and an end of trust decide to the microsecond on the token of a chain', () => {
  const text = micros => `${new Date(Number(micros / 1000000n) * 1000).toISOString().slice(0, 19)}.${
    String(micros % 1000000n).padStart(6, '0')}Z`;
  const latestOf = (input, validationTime) =>
    tokenChain({...input, validationTime, deadline: '9999-12-31T23:59:59Z'}).latest;
  const rsa = stated('rsa-token'), rsaEvidence = inputOf(timed, rsa, snapshotAndRoot);
  const first = latestOf(rsaEvidence, rsa.validationTime);
  const rsaAt = deadline => firstTokenAt(rsa.validationTime, rsaEvidence, deadline);
  assert.deepEqual([rsaAt(text(first + 1n)), rsaAt(text(first))], ['counts', 'after-the-deadline']);
  const logKey = stated('log-key-end'), logEvidence = evidenceBytes(logKey.evidence);
  const token = latestOf(logEvidence, logKey.validationTime);
  const endedAt = trustedUntil => coverageAt(logKey.proof, {...configured(logKey.timeSource), trustedUntil},
    logKey.validationTime, logEvidence).join(' ');
  assert.equal(endedAt(text(token + 1n)), 'counts');
  assert.match(endedAt(text(token)), /after-the-deadline/);
});
