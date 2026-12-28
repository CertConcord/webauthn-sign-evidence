import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {readCoveredRecord, readLogTimeRecord, readOperationRecord, readTokenRenewalRecord} from './covered-record.mjs';
import {inspectSyntheticOperation} from './evidence.mjs';
import {checkFixedToken} from './fixed-timestamp-token.mjs';
import {afterKeyEnd, evidenceBytes, keyEnd} from './log-key-end.mjs';
import {chainInput, revocationInput, tokenChain} from './token-chain.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const vector = JSON.parse(read('timestamp-token-chain.json'));
const revoked = JSON.parse(read('timestamp-certificate-revoked.json'));
const ruleOrder = JSON.parse(read('caller-rule-order.json'));
const operation = read('operation-evidence.json');
const base64 = value => Buffer.from(value, 'base64');
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex');
const root = name => base64(vector.rootsDerBase64[name]);
// The operation record is not a member of recordsBase64.
const recordBytes = name => name === 'operation' ? operation : base64(vector.recordsBase64[name]);
const tokenBytes = name => base64(vector.tokens[name].tokenDerBase64);

const chainResult = input => tokenChain(input).result;
const inputOf = item => ({record: operation, lastRoot: root(item.root),
  chain: item.chain.map(link => ({token: tokenBytes(link.token),
    ...(link.record && {record: recordBytes(link.record)})})),
  trusted: item.trusted.map(root), deadline: vector.classicalDeadline,
  validationTime: item.validationTime});

test('a chain of timestamp tokens gives the recorded result at its validation time', async context => {
  for (const item of vector.cases)
    await context.test(item.id, () => assert.equal(chainResult(inputOf(item)), item.expected));
});

test('a revoked certificate decides on the tokens under it or under its key', async context => {
  assert.equal(revoked.operationDeadline, vector.classicalDeadline);
  for (const {id, validationTime, evidence, revocations, expected} of revoked.chains)
    await context.test(id, () => assert.equal(chainResult({validationTime,
      ...chainInput(revoked, evidence, {operation}), deadline: revoked.operationDeadline,
      revocations: revocationInput(revoked, revocations)}), expected));
});

const three = JSON.parse(read('timestamp-token-chain-of-three.json'));
const threeInput = ({validationTime, evidence, revocations}) => ({validationTime,
  ...chainInput(three, evidence, {operation}), deadline: three.operationDeadline,
  revocations: revocationInput(three, revocations)});

test('every link of a chain of three tokens decides, from the first to the last', async context => {
  assert.deepEqual([three.issuedByTsa, three.timesAreSynthetic, three.operationDeadline],
    [false, true, vector.classicalDeadline]);
  for (const item of three.cases)
    await context.test(item.id, () => assert.equal(chainResult(threeInput(item)), item.expected));
});

test('each wrong link in a chain of three tokens is the only one', () => {
  const root = name => base64(three.rootsDerBase64[name]);
  // For each later link: the record holds the token before it, its root is the one that issued that
  // token, and the token of the link covers the record.
  const links = id => {
    const {chain, record} = threeInput(three.cases.find(item => item.id === id));
    return chain.slice(1).map((link, index) => {
      const held = readTokenRenewalRecord(link.record);
      let covers = true;
      try { checkFixedToken(link.token, link.record, root('root')); } catch { covers = false; }
      if (index === 0) checkFixedToken(chain[0].token, record, root('root'));
      return [held.token.equals(chain[index].token), held.root.equals(root('root')), covers];
    });
  };
  const right = [true, true, true];
  assert.deepEqual(links('three-tokens'), [right, right]);
  assert.deepEqual(links('second-record-holds-another-token'), [[false, true, true], right]);
  assert.deepEqual(links('third-record-holds-another-token'), [right, [false, true, true]]);
  assert.deepEqual(links('third-record-holds-another-trusted-root'), [right, [true, false, true]]);
  assert.deepEqual(links('third-token-over-another-record'), [right, [true, true, false]]);
  // That token is right for the record that it names, so its record is the only fault.
  const {tokenDerBase64: moved, record: covered} = three.tokens.thirdOverSecondRecord;
  checkFixedToken(base64(moved), base64(three.recordsBase64[covered]), root('root'));
  for (const id of ['third-earlier-than-second', 'second-earlier-than-first', 'second-outside-its-certificates'])
    assert.deepEqual(links(id), [right, right]);
  for (const {tokenDerBase64, tokenDerSha256} of Object.values(three.tokens))
    assert.equal(sha256(base64(tokenDerBase64)), tokenDerSha256);
});

test('the first rule that fails gives the result of a chain', async context => {
  const sources = {'timestamp-token-chain.json': vector, 'timestamp-certificate-revoked.json': revoked};
  const named = {operation, atTheDeadline: base64(ruleOrder.recordsBase64.atTheDeadline)};
  for (const {id, vector: name, validationTime, evidence, revocations, expected} of ruleOrder.chains)
    await context.test(id, () => assert.equal(chainResult({validationTime,
      ...chainInput(sources[name], evidence, named), deadline: vector.classicalDeadline,
      revocations: revocationInput(sources[name], revocations)}), expected));
});

test('the vector of caller rules states synthetic times, and each new token is valid over its record', () => {
  assert.deepEqual([ruleOrder.issuedByTsa, ruleOrder.timesAreSynthetic], [false, true]);
  const {covered} = JSON.parse(read('first-token-renewal.json'));
  const checkpoint = JSON.parse(read('log-checkpoint-coverage.json')).covered.signatureOnly;
  for (const [name, {record, genTime, tokenDerBase64, tokenDerSha256}] of Object.entries(ruleOrder.tokens)) {
    const bytes = base64(tokenDerBase64);
    assert.equal(sha256(bytes), tokenDerSha256, name);
    const over = ruleOrder.recordsBase64[record] ??
      (record === 'signatureOnly' ? checkpoint : covered[record]).bytesBase64;
    assert.equal(checkFixedToken(bytes, base64(over), base64(ruleOrder.rootsDerBase64.root)).genTime, genTime, name);
  }
});

test('the vector of revoked certificates states synthetic times and the hash of each token', () => {
  assert.deepEqual([revoked.issuedByTsa, revoked.timesAreSynthetic], [false, true]);
  for (const item of Object.values(revoked.tokens))
    assert.equal(createHash('sha256').update(item.tokenDerBase64, 'base64').digest('hex'), item.tokenDerSha256);
});

test('a revoked certificate also decides on the time of a log checkpoint after its key ended', () => {
  const item = keyEnd.cases.find(({id}) => id === 'checkpoint-covered');
  const evidence = evidenceBytes(item.evidence);
  const {notes: [note], publicKeyRawHex} = readLogTimeRecord(evidence.record);
  const {signer} = checkFixedToken(evidence.chain[0].token, evidence.record, evidence.lastRoot);
  const decide = revocations => afterKeyEnd({note, time: 0n, publicKeyRawHex},
    item.timeSource.trustedUntil, item.validationTime, {...evidence, revocations});
  assert.deepEqual(decide(undefined), ['counts']);
  assert.deepEqual(decide([{certificate: signer.raw, revokedAt: '2027-07-01T00:00:00Z', reason: 1}]),
    ['token-chain', 'not-renewed-before-revocation']);
});

test('the first token covers the record with the listed signature', () => {
  const [listed, ...others] = inspectSyntheticOperation(readCoveredRecord(operation),
    {requireAttestation: false, requireUserPresence: false, requireUserVerification: false,
      requireAssociatedWebAuthnResult: false}).classicalSignatures;
  assert.equal(others.length, 0);
  assert.equal(sha256(readOperationRecord(operation).signature), listed.signatureHash);
});

test('the chain vector states synthetic times and the hash of each token', () => {
  assert.equal(vector.issuedByTsa, false);
  assert.equal(vector.timesAreSynthetic, true);
  for (const [name, item] of Object.entries(vector.tokens))
    assert.equal(sha256(tokenBytes(name)), item.tokenDerSha256, name);
});

test('a changed byte in any part of a chain breaks it', () => {
  const input = inputOf(vector.cases.find(({id}) => id === 'three-tokens'));
  assert.equal(chainResult(input), 'counts');
  const changed = bytes => {
    const copy = Buffer.from(bytes);
    copy[copy.length >> 1] ^= 1;
    return copy;
  };
  assert.notEqual(chainResult({...input, record: changed(operation)}), 'counts');
  for (const index of input.chain.keys())
    for (const part of Object.keys(input.chain[index]))
      assert.notEqual(chainResult({...input, chain: input.chain.map((link, place) =>
        place === index ? {...link, [part]: changed(link[part])} : link)}), 'counts', `${index} ${part}`);
});
