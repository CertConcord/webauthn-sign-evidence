// Builds vectors/caller-rule-pairs.json: chains of ML-DSA-87 timestamp tokens over four records, in which
// every two rules of the callers of the RSA token, the operation signature and the checkpoint signatures
// that can fail together do so. The keys exist only in memory, so a rebuild yields new roots and new,
// equally valid tokens. No certificate was revoked, and no RSA or Ed25519 signature is made. An optional
// argument names another output file.
import {createHash} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {combinationsOf, renewalRecord, resultOf, sources} from '../reference/caller-combinations.mjs';
import {issue, newRoot, newSigner, utcTime} from './synthetic-timestamp.mjs';

const base64 = value => Buffer.from(value).toString('base64');
const [begin, end] = [utcTime('261101000000Z'), utcTime('371201000000Z')];
const validity = [begin, end];
const roots = {root: newRoot({validity}), other: newRoot({validity, serial: '03'})};
const signers = Object.fromEntries([['a', validity], ['b', validity], ['short', [begin, utcTime('261120000000Z')]],
  ['late', [utcTime('270101000000Z'), end]]].map(([name, period], index) =>
  [name, newSigner({issuer: roots.root, serial: `7${index + 1}`, ownKey: true, validity: period})]));
const rootDerBase64 = base64(roots.root.certificate);

// The signer, the time and, for a renewal, the token that its record holds.
const issued = {
  early: ['a', '20261110000000Z'], normal: ['a', '20261201000000Z'], afterDeadline: ['a', '20270401000000Z'],
  outside: ['late', '20261110000000Z'], short: ['short', '20261110000000Z'],
  earlyRenewed: ['b', '20270201000000Z', 'early'], normalRenewed: ['b', '20270201000000Z', 'normal'],
  earlyRenewedOutside: ['late', '20261220000000Z', 'early'], earlyRenewedBefore: ['b', '20261105000000Z', 'early'],
  shortRenewedLate: ['b', '20261210000000Z', 'short'],
};
let serial = 0xd00;
const tokens = Object.fromEntries(Object.entries(sources).map(([record, bytes]) => {
  const list = {};
  for (const [name, [signer, genTime, holds]] of Object.entries(issued))
    list[name] = {signer, ...(holds && {holds}), ...issue(holds ? renewalRecord(list[holds].tokenDerBase64, rootDerBase64) : bytes,
      genTime, (serial++).toString(16).padStart(4, '0'), undefined, {signer: signers[signer]})};
  return [record, list];
}));

const chain = (first, ...later) => [{token: first}, ...later.map(([token, holds]) => ({token, holds}))];
const chains = [[], ...['early', 'normal', 'afterDeadline', 'outside', 'short'].map(name => chain(name)),
  chain('early', ['earlyRenewed', 'early']), chain('normal', ['normalRenewed', 'normal']),
  chain('early', ['normalRenewed', 'normal']), chain('early', ['earlyRenewed', 'early'], ['earlyRenewed', 'unreadable']),
  chain('early', ['normalRenewed', 'early']), chain('early', ['earlyRenewedOutside', 'early']),
  chain('early', ['earlyRenewedBefore', 'early']), chain('short', ['shortRenewedLate', 'short'])];
const both = ['root', 'other'];
const right = {root: 'root', trusted: both}, wrongRoot = {root: 'other', trusted: both}, notTrusted = {root: 'root', trusted: ['other']};
const fact = (certificate, day, reason) => ({certificate, revokedAt: day + 'T00:00:00Z', reason});
// Reason 1 asks for a renewal before the limit; with reason 4 only a token from before it is valid.
const a4 = fact('a', '2026-11-08', 4), a1 = fact('a', '2026-11-08', 1), rsa4 = fact('rsa', '2026-11-20', 4), rsa1 = fact('rsa', '2026-11-08', 1);
const parts = {chains, roots: [right, wrongRoot, notTrusted],
  times: ['2026-11-05', '2026-11-25', '2026-12-15', '2027-06-01', '2039-01-01'].map(day => day + 'T00:00:00Z'),
  facts: [{}, ...[[{}], [a4], [a1], [fact('a', '2027-03-01', 1)], [rsa4], [rsa1], [fact('rsa', '2026-12-20', 1)],
    [rsa4, a4], [rsa4, a1]].map(revocations => ({revocations}))]};

// One case for each rule of each caller. The expected result is written here and not computed.
const [NOVEMBER, NOVEMBER_25, DECEMBER, JUNE, LATE] = parts.times;
const cases = [];
const add = (who, record, links, validationTime, expected, revocations, anchors = right) => cases.push({
  id: `${who.caller}-${who.signature ?? who.rsaRoot ?? 'listed'}-${expected}`, ...who,
  ...(record && {evidence: {record, chain: links, ...anchors}}), validationTime, ...(revocations && {revocations}), expected});
const [, EARLY, NORMAL, AFTER, OUTSIDE, , , NORMAL_RENEWED, OTHER_TOKEN, UNREADABLE, , , BEFORE, TOO_LATE] = chains;
const rsa = {caller: 'rsaToken', rsaRoot: 'stored'}, S = 'snapshotAndRoot';
add(rsa, null, null, NOVEMBER, 'before-the-first-token');
add(rsa, null, null, DECEMBER, 'revocation-form', [{}]);
add(rsa, null, null, DECEMBER, 'counts');
add(rsa, null, null, DECEMBER, 'token-after-revocation', [rsa4]);
add(rsa, null, null, DECEMBER, 'no-renewal', [rsa1]);
add({...rsa, rsaRoot: 'starts-one-second-after-gen-time'}, null, null, DECEMBER, 'first-token-outside-its-certificates');
add(rsa, 'operation', NORMAL, DECEMBER, 'snapshot-not-covered');
add({...rsa, rsaRoot: 'starts-at-gen-time'}, S, NORMAL, DECEMBER, 'root-not-covered');
add(rsa, S, NORMAL, DECEMBER, 'after-the-deadline', [rsa1]);
add(rsa, S, EARLY, DECEMBER, 'earlier-than-the-first-token');
add(rsa, S, OUTSIDE, DECEMBER, 'outside-its-certificates');
add(rsa, S, NORMAL_RENEWED, DECEMBER, 'before-the-last-token');
add(rsa, S, NORMAL, LATE, 'certificates-ended');
add(rsa, S, NORMAL, DECEMBER, 'not-renewed-before-revocation', [a1]);
cases.push({...cases.at(-1), id: 'rsaToken-stored-token-after-revocation-in-the-chain', revocations: [a4], expected: 'token-after-revocation'});
const operation = {caller: 'operationSignature'}, checkpoint = {caller: 'checkpointSignature', signature: 'previous'};
add(operation, null, null, NOVEMBER, 'no-coverage');
add(operation, 'previousCheckpoint', EARLY, NOVEMBER_25, 'content-not-covered');
add(checkpoint, null, null, NOVEMBER, 'no-coverage');
add(checkpoint, 'operation', EARLY, NOVEMBER_25, 'checkpoint-record');
add(checkpoint, 'otherKeyAndCheckpoint', EARLY, NOVEMBER_25, 'log-key-not-covered');
add({...checkpoint, signature: 'current'}, 'previousCheckpoint', EARLY, NOVEMBER_25, 'checkpoint-not-covered');
// Two faults, a rule about the record and the form of the facts. The record comes first.
for (const {id, ...item} of cases.slice(-3).filter(({expected}) => expected !== 'log-key-not-covered'))
  cases.push({...item, id: id + '-before-the-form-of-the-facts', revocations: [{}]});
for (const [who, record] of [[operation, 'operation'], [checkpoint, 'previousCheckpoint']]) {
  add(who, record, EARLY, NOVEMBER_25, 'counts');
  add(who, record, EARLY, NOVEMBER_25, 'revocation-form', [{}]);
  add(who, record, AFTER, JUNE, 'after-the-deadline');
  add(who, record, OUTSIDE, NOVEMBER_25, 'outside-its-certificates');
  add(who, record, EARLY, NOVEMBER, 'before-the-last-token');
  add(who, record, EARLY, LATE, 'certificates-ended');
  add(who, record, EARLY, NOVEMBER_25, 'token-after-revocation', [a4]);
  add(who, record, EARLY, NOVEMBER_25, 'not-renewed-before-revocation', [a1]);
}
for (const [who, record] of [[rsa, S], [operation, 'operation'], [checkpoint, 'previousCheckpoint']]) {
  add(who, record, [], DECEMBER, 'no-token');
  add(who, record, UNREADABLE, DECEMBER, 'renewal-record');
  add(who, record, OTHER_TOKEN, JUNE, 'token-not-covered');
  add(who, record, NORMAL, DECEMBER, 'root-not-trusted', undefined, notTrusted);
  add(who, record, NORMAL, DECEMBER, 'token-not-verified', undefined, wrongRoot);
  add(who, record, TOO_LATE, DECEMBER, 'renewed-too-late');
  add(who, record, BEFORE, DECEMBER, 'earlier-than-the-renewed-token');
}

const vector = {
  scope: 'The callers of the RSA token, the operation signature and the two checkpoint signatures at a validation time, with every combination of the chains, roots, validation times and revocations in parts over each of four records and without evidence. runs has the number of each result and the SHA-256 value of all results in order, joined with a line feed. A test signer issued the tokens and chose every genTime; no TSA took part and no certificate was revoked. The rules belong to this component.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  certificatesDerBase64: {...Object.fromEntries(Object.entries(signers).map(([name, {certificate}]) => [name, base64(certificate)])),
    rsa: JSON.parse(readFileSync(new URL('../vectors/rsa-timestamp-certificate-validity.json', import.meta.url))).certificatesDerBase64.rsa},
  rootsDerBase64: Object.fromEntries(Object.entries(roots).map(([name, {certificate}]) => [name, base64(certificate)])),
  tokens,
  parts,
  cases,
};
vector.runs = [...['stored', 'starts-at-gen-time', 'starts-one-second-after-gen-time'].map(rsaRoot => ({caller: 'rsaToken', rsaRoot})),
  operation, checkpoint, {...checkpoint, signature: 'current'}].flatMap(who => [undefined, ...Object.keys(sources)].map(record => {
  const found = [...combinationsOf(vector, record)].map(input => resultOf(who, input)), results = {};
  for (const result of found) results[result] = (results[result] ?? 0) + 1;
  return {id: `${who.caller}-${who.signature ?? who.rsaRoot ?? 'listed'}-${record ?? 'without-evidence'}`,
    ...who, ...(record && {record}), count: found.length, results,
    sha256: createHash('sha256').update(found.join('\n')).digest('hex')};
}));
writeFileSync(process.argv[2] ?? new URL('../vectors/caller-rule-pairs.json', import.meta.url), JSON.stringify(vector, null, 1) + '\n');
