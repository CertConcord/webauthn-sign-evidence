import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {sources as records} from './caller-combinations.mjs';
import {resultByRules} from './caller-rule-pairs.mjs';
import {elements} from './fixed-timestamp-token.mjs';
import {keyEndEvidence, keyEndResult} from './log-key-end-combinations.mjs';
import {factsAt} from './rules-alone.mjs';
import {countsAt, firstTokenAt, operation, verified} from './timed-callers.mjs';
import {chainInput, revocationsAt, tokenChain} from './token-chain.mjs';

const path = new URL('../vectors/timestamp-revocation-keys.json', import.meta.url);
const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url)));
const vector = JSON.parse(readFileSync(path));
const REVOKED = 'timestamp-certificate-revoked.json', LOG = 'log-key-end-rule-pairs.json';
const sources = {[REVOKED]: load(REVOKED), [LOG]: load(LOG)};
const revoked = sources[REVOKED], pairs = sources[LOG], {covered} = load('log-checkpoint-coverage.json');
const base64 = value => Buffer.from(value, 'base64');
const originalOf = ({vector: name, of}) => base64(sources[name].certificatesDerBase64[of]);
const certificates = Object.fromEntries(Object.entries(vector.certificates).map(([name, item]) =>
  [name, [...item.changes].reverse().reduce((bytes, {at, remove, insertHex}) =>
    Buffer.concat([bytes.subarray(0, at), Buffer.from(insertHex, 'hex'), bytes.subarray(at + remove)]), originalOf(item))]));
const factsOf = ({revocations}) => revocations.map(fact => ({...fact, certificate: certificates[fact.certificate]}));

const given = evidence => evidence && chainInput(revoked, evidence, records);

test('a fact decides on the operation by the key of its certificate', async context => {
  for (const item of vector.chains)
    await context.test(item.id, () => assert.equal(tokenChain({...chainInput(revoked, item.evidence, {operation}),
      deadline: revoked.operationDeadline, validationTime: item.validationTime, revocations: factsOf(item)}).result, item.expected));
});

test('a fact decides on the RSA token by the key of its certificate', async context => {
  for (const item of vector.firstToken)
    await context.test(item.id, () =>
      assert.equal(firstTokenAt(item.validationTime, given(item.evidence), undefined, factsOf(item)), item.expected));
});

test('a fact decides on each checkpoint signature by the key of its certificate', async context => {
  const named = Object.fromEntries(['previousCheckpoint', 'currentCheckpoint'].map(name => [name, base64(covered[name].bytesBase64)]));
  for (const item of vector.checkpoints)
    await context.test(item.id, () => assert.deepEqual(Object.fromEntries(['previous', 'current'].map(name => [name, countsAt(verified[name],
      {...chainInput(revoked, item[name], named), revocations: factsOf(item)}, item.validationTime)])), item.expected));
});

test('a fact decides after the end of a log key by the key of its certificate', async context => {
  for (const item of vector.keyEnd)
    await context.test(item.id, () => assert.equal(keyEndResult(pairs, item.log,
      {evidence: keyEndEvidence(pairs, item.evidence, factsOf(item)), validationTime: item.validationTime}), item.expected));
});

// These rules find the key of a certificate on their own.
test('each rule on its own gives the same result', async context => {
  const named = Object.fromEntries(['previousCheckpoint', 'currentCheckpoint'].map(name => [name, base64(covered[name].bytesBase64)]));
  const byRules = (caller, run, evidence, item) => resultByRules(caller, run, {evidence, validationTime: item.validationTime},
    factsAt(item.validationTime, factsOf(item)));
  for (const item of vector.chains) await context.test('operation ' + item.id, () =>
    assert.equal(byRules('operationSignature', {}, given(item.evidence), item), item.expected));
  for (const item of vector.firstToken) await context.test('RSA token ' + item.id, () =>
    assert.equal(byRules('rsaToken', {rsaRoot: 'stored'}, given(item.evidence), item), item.expected));
  for (const item of vector.checkpoints) for (const signature of ['previous', 'current'])
    await context.test(`${signature} checkpoint ${item.id}`, () => assert.equal(
      byRules('checkpointSignature', {signature}, chainInput(revoked, item[signature], named), item), item.expected[signature]));
});

// The fields of a certificate after the public key and before it, and its signature
test('each certificate is a copy with another public key field and nothing else', () => {
  for (const [name, bytes] of Object.entries(certificates)) {
    const [mine, theirs] = [bytes, originalOf(vector.certificates[name])].map(value => {
      const [signed, ...rest] = elements(elements(value)[0].content), fields = elements(signed.content);
      return {key: fields[6].raw.toString('hex'), others: [...fields.slice(0, 6), ...fields.slice(7), ...rest].map(({raw}) => raw.toString('hex'))};
    });
    assert.deepEqual(mine.others, theirs.others, name);
    assert.notEqual(mine.key, theirs.key, name);
    assert.equal(elements(bytes).length, 1, name);
  }
});

const node = (tag, ...list) => {
  const content = Buffer.concat(list), header = Buffer.from([tag, 0x82, content.length >> 8, content.length & 255]);
  return Buffer.concat([header, content]);
};
const decide = certificate => {
  const [chain] = vector.chains;
  return tokenChain({...chainInput(revoked, chain.evidence, {operation}), deadline: revoked.operationDeadline,
    validationTime: chain.validationTime, revocations: [{certificate, revokedAt: '2027-01-01T00:00:00Z'}]}).result;
};

// The second reader does not look at the content of the parameters.
test('Node.js does not read a certificate whose parameters are a NULL with content', () => {
  const bytes = base64(revoked.certificatesDerBase64.first), [signed, ...rest] = elements(elements(bytes)[0].content);
  const fields = elements(signed.content).map(({raw}) => raw), [algorithm, bits] = elements(elements(fields[6])[0].content);
  const [identifier] = elements(algorithm.content);
  const copy = parameters => {
    const list = Buffer.concat([identifier.raw, Buffer.from(parameters, 'hex')]);
    const key = node(0x30, Buffer.from([0x30, list.length]), list, bits.raw);
    return node(0x30, node(0x30, ...fields.slice(0, 6), key, ...fields.slice(7)), ...rest.map(({raw}) => raw));
  };
  assert.deepEqual(['0500', '050100'].map(copy).map(decide), ['not-renewed-before-revocation', 'revocation-form']);
});

// The version is absent in a certificate of version 1, so the key is one field earlier.
test('the key is found in a certificate of version 1', () => {
  const bytes = base64(revoked.certificatesDerBase64.first), [signed, ...rest] = elements(elements(bytes)[0].content);
  const [, ...fields] = elements(signed.content);
  // Version 1 has no extensions.
  const older = node(0x30, node(0x30, ...fields.slice(0, 6).map(({raw}) => raw)), ...rest.map(({raw}) => raw));
  assert.equal(decide(older), 'not-renewed-before-revocation');
});

test('a wrong form is found before the time of the fact is compared', () => {
  const fact = {certificate: certificates['rsa-one-number'], revokedAt: '2027-01-01T00:00:00Z'};
  for (const at of ['2026-01-01T00:00:00Z', '2028-01-01T00:00:00Z']) assert.throws(() => revocationsAt(at, [fact]), {message: 'DER structure'});
});

test('the vector states its inputs, uses each certificate, and its builder gives the same bytes again', () => {
  assert.deepEqual([vector.issuedByTsa, vector.timesAreSynthetic, vector.signaturesMadeForThisVector], [false, true, false]);
  const items = [vector.chains, vector.firstToken, vector.checkpoints, vector.keyEnd].flat();
  assert.deepEqual([...new Set(items.flatMap(({revocations}) => revocations.map(({certificate}) => certificate)))].sort(), Object.keys(certificates).sort());
  const directory = mkdtempSync(join(tmpdir(), 'webauthn-revocation-keys-'));
  try {
    const copy = join(directory, 'vector.json');
    const builder = fileURLToPath(new URL('../tools/build-revocation-key-vectors.mjs', import.meta.url));
    const result = spawnSync(process.execPath, [builder, copy], {encoding: 'utf8', timeout: 120_000});
    assert.equal(result.status, 0, result.stderr);
    assert(readFileSync(copy).equals(readFileSync(path)), 'other bytes');
  } finally {
    rmSync(directory, {recursive: true, force: true, maxRetries: 10});
  }
});
