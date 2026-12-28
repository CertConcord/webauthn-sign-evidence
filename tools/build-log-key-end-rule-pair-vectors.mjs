// Builds vectors/log-key-end-rule-pairs.json: chains of ML-DSA-87 timestamp tokens over four log time records, in
// which every two rules of the caller for a log key that has ended can fail together if they can at all. The proofs
// and checkpoints are those of log-time-coverage.json and log-proof.json. The token keys exist only in memory, so a
// rebuild yields new roots and new, equally valid tokens. No certificate was revoked, and no RSA or Ed25519
// signature is made. An optional argument names another output file.
import {createHash} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {renewalRecord} from '../reference/caller-combinations.mjs';
import {keyEndCombinations, keyEndResult, recordsOf} from '../reference/log-key-end-combinations.mjs';
import {issue, newRoot, newSigner, utcTime} from './synthetic-timestamp.mjs';

const {keys, proofs} = JSON.parse(readFileSync(new URL('../vectors/log-time-coverage.json', import.meta.url)));
const base64 = value => Buffer.from(value).toString('base64');
const [begin, end] = [utcTime('261101000000Z'), utcTime('371201000000Z')];
const validity = [begin, end];
const roots = {root: newRoot({validity}), other: newRoot({validity, serial: '03'})};
const signers = Object.fromEntries([['a', validity], ['b', validity], ['short', [begin, utcTime('261120000000Z')]],
  ['late', [utcTime('270101000000Z'), end]]].map(([name, period], index) =>
  [name, newSigner({issuer: roots.root, serial: `7${index + 5}`, ownKey: true, validity: period})]));
const rootDerBase64 = base64(roots.root.certificate);

// Every checkpoint that decides in one of the logs, under the key of the log.
const everyCheckpoint = JSON.stringify({format: 'synthetic-log-time-record-v1', publicKeyRawHex: keys.log.publicKeyRawHex,
  checkpointNotesBase64: [...['ordinary', 'damagedConsistencyPath', 'withoutKey', 'oneSecondBefore'].map(name => proofs[name].checkpointNoteBase64),
    proofs.inThePreviousTree.previousCheckpointBase64]});

// The signer, the time and, for a renewal, the token that its record holds.
const issued = {
  early: ['a', '20261115000000Z'], normal: ['a', '20270501000000Z'], afterEnd: ['a', '20270701000000Z'],
  outside: ['late', '20261115000000Z'], short: ['short', '20261115000000Z'],
  earlyRenewed: ['b', '20270801000000Z', 'early'], normalRenewed: ['b', '20270801000000Z', 'normal'],
  earlyRenewedBefore: ['b', '20261110000000Z', 'early'], shortRenewedLate: ['b', '20261210000000Z', 'short'],
};
const recordsBase64 = {everyCheckpoint: base64(everyCheckpoint)};
let serial = 0xe00;
const tokens = Object.fromEntries(Object.entries(recordsOf({recordsBase64})).map(([record, bytes]) => {
  const list = {};
  for (const [name, [signer, genTime, holds]] of Object.entries(issued))
    list[name] = {signer, ...(holds && {holds}), ...issue(holds ? renewalRecord(list[holds].tokenDerBase64, rootDerBase64) : bytes,
      genTime, (serial++).toString(16).padStart(4, '0'), undefined, {signer: signers[signer]})};
  return [record, list];
}));

const chain = (first, ...later) => [{token: first}, ...later.map(([token, holds]) => ({token, holds}))];
const named = {none: [], early: chain('early'), normal: chain('normal'), afterEnd: chain('afterEnd'), outside: chain('outside'), short: chain('short'),
  earlyRenewed: chain('early', ['earlyRenewed', 'early']), normalRenewed: chain('normal', ['normalRenewed', 'normal']),
  otherToken: chain('early', ['normalRenewed', 'normal']), unreadable: chain('early', ['earlyRenewed', 'early'], ['earlyRenewed', 'unreadable']),
  wrongRecord: chain('early', ['normalRenewed', 'early']), before: chain('early', ['earlyRenewedBefore', 'early']),
  late: chain('short', ['shortRenewedLate', 'short'])};
const both = ['root', 'other'];
const right = {root: 'root', trusted: both}, wrongRoot = {root: 'other', trusted: both}, notTrusted = {root: 'root', trusted: ['other']};
const fact = (day, reason) => [{certificate: 'a', revokedAt: day + 'T00:00:00Z', reason}];
// Reason 1 asks for a renewal before the limit; with reason 4 only a token from before it is valid.
const form = [{}], a4 = fact('2026-11-08', 4), a1 = fact('2026-11-08', 1), afterRenewal = fact('2027-08-15', 1), afterToken = fact('2027-05-15', 4);
const END = '2027-06-01T00:00:00Z', AFTER = '2027-06-01T00:00:01Z', SEPTEMBER = '2027-09-01T00:00:00Z', LATE = '2039-01-01T00:00:00Z';
const good = {key: 'log', accuracyMicros: 1000000, operatorIndependent: true, trustedUntil: END};
const {trustedUntil: _, ...noEnd} = good, {accuracyMicros: __, ...noAccuracy} = good;
const logs = {
  ordinary: {proof: 'ordinary', timeSource: good}, previousDecides: {proof: 'inThePreviousTree', timeSource: good},
  noEnd: {proof: 'ordinary', timeSource: noEnd}, earlyEnd: {proof: 'ordinary', timeSource: {...good, trustedUntil: '2026-11-12T00:00:00Z'}},
  anotherSource: {proof: 'ordinary', timeSource: {...good, key: 'other'}}, operator: {proof: 'ordinary', timeSource: {...good, operatorIndependent: false}},
  ed25519: {proof: 'log-proof.json', timeSource: {...good, key: 'log-test-policy.json'}}, noAccuracy: {proof: 'ordinary', timeSource: noAccuracy},
  lowAccuracy: {proof: 'ordinary', timeSource: {...good, accuracyMicros: 999999}}, refusedProof: {proof: 'damagedConsistencyPath', timeSource: good},
  contentMissing: {proof: 'withoutKey', timeSource: good}, reachesTheDeadline: {proof: 'oneSecondBefore', timeSource: good},
};
const parts = {logs, chains: Object.values(named), roots: [right, wrongRoot, notTrusted], times: [null, END, AFTER, SEPTEMBER, LATE],
  facts: [{}, ...[form, a4, a1, afterRenewal, afterToken].map(revocations => ({revocations}))]};

// The expected result of each case is written here and not computed.
const cases = [];
const add = (id, expected, {log = 'ordinary', record = 'everyCheckpoint', links = 'normal', time = SEPTEMBER, facts, anchors = right} = {}) => {
  const [first, chainRule] = expected.split(' ');
  cases.push({id, log, ...(record && {evidence: {record, chain: named[links], ...anchors}}), ...(time && {validationTime: time}),
    ...(facts && {revocations: facts}), expected: first, ...(chainRule && {chainRule})});
};
for (const [log, expected] of [['anotherSource', 'not-a-time-source'], ['operator', 'operator-not-independent'], ['ed25519', 'not-ml-dsa-87'],
  ['noAccuracy', 'accuracy-not-configured'], ['lowAccuracy', 'accuracy-below-one-second'], ['refusedProof', 'proof-refused'],
  ['contentMissing', 'content-not-covered'], ['reachesTheDeadline', 'not-before-the-deadline'], ['previousDecides', 'counts']]) add('log-' + log, expected, {log});
add('previous-decides-and-another-key', 'log-key-not-covered', {log: 'previousDecides', record: 'anotherKey'});
add('previous-decides-and-another-checkpoint', 'checkpoint-not-covered', {log: 'previousDecides', record: 'anotherCheckpoint'});
add('covered', 'counts');
add('no-validation-time', 'no-validation-time', {time: null});
add('no-evidence', 'log-key-ended', {record: null, time: AFTER});
add('older-format', 'time-record', {record: 'olderFormat'});
add('another-key', 'log-key-not-covered', {record: 'anotherKey'});
add('another-checkpoint', 'checkpoint-not-covered', {record: 'anotherCheckpoint'});
for (const [links, rule] of [['none', 'no-token'], ['unreadable', 'renewal-record'], ['otherToken', 'token-not-covered'], ['outside', 'outside-its-certificates'],
  ['afterEnd', 'after-the-deadline'], ['late', 'renewed-too-late'], ['before', 'earlier-than-the-renewed-token']]) add('chain-' + rule, 'token-chain ' + rule, {links});
add('token-before-the-checkpoint', 'checkpoint-after-the-token', {links: 'early'});
add('chain-root-not-trusted', 'token-chain root-not-trusted', {anchors: notTrusted});
add('chain-token-not-verified', 'token-chain token-not-verified', {anchors: wrongRoot});
add('chain-before-the-last-token', 'token-chain before-the-last-token', {links: 'normalRenewed', time: AFTER});
add('chain-certificates-ended', 'token-chain certificates-ended', {time: LATE});
// Both sides of the end of trust, with facts
add('at-the-end-and-form-of-the-facts', 'counts', {time: END, facts: form});
add('after-the-end-and-form-of-the-facts', 'token-chain revocation-form', {time: AFTER, facts: form});
add('at-the-end-and-revocation', 'counts', {time: END, facts: a4});
add('after-the-end-and-revocation', 'token-chain token-after-revocation', {time: AFTER, facts: a4});
add('after-the-end-and-no-renewal-before-the-revocation', 'token-chain not-renewed-before-revocation', {time: AFTER, facts: a1});
add('no-end-and-form-of-the-facts', 'counts', {log: 'noEnd', facts: form});
add('no-end-no-validation-time-and-form-of-the-facts', 'counts', {log: 'noEnd', time: null, facts: form});
add('no-validation-time-and-form-of-the-facts', 'no-validation-time', {time: null, facts: form});
// Two faults, one of them the form of the facts
add('older-format-and-form-of-the-facts', 'time-record', {record: 'olderFormat', facts: form});
add('another-key-and-form-of-the-facts', 'log-key-not-covered', {record: 'anotherKey', facts: form});
add('another-checkpoint-and-form-of-the-facts', 'checkpoint-not-covered', {record: 'anotherCheckpoint', facts: form});
add('form-of-the-facts-and-no-token', 'token-chain revocation-form', {links: 'none', facts: form});
add('form-of-the-facts-and-token-before-the-checkpoint', 'token-chain revocation-form', {links: 'early', facts: form});
add('operator-and-form-of-the-facts', 'operator-not-independent', {log: 'operator', facts: form});
// A renewal before the limit, none, and a token from before the limit
add('renewed-before-the-revocation', 'counts', {links: 'normalRenewed', facts: afterRenewal});
add('not-renewed-before-the-revocation', 'token-chain not-renewed-before-revocation', {facts: afterRenewal});
add('token-before-the-revocation', 'counts', {facts: afterToken});

const vector = {
  scope: 'The caller for the time of a log checkpoint after the end of trust in the log key, with facts about revoked certificates. runs has one log of parts with one of four records, or without evidence, and every combination of the chains, roots, validation times and facts in parts. It gives the number of each result and the SHA-256 value of all results in order, joined with a line feed. A test signer issued the tokens and chose every genTime; no TSA took part and no certificate was revoked. The rules belong to this component.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  certificatesDerBase64: Object.fromEntries(Object.entries(signers).map(([name, {certificate}]) => [name, base64(certificate)])),
  rootsDerBase64: Object.fromEntries(Object.entries(roots).map(([name, {certificate}]) => [name, base64(certificate)])),
  recordsBase64,
  tokens,
  parts,
  cases,
};
vector.runs = Object.keys(logs).flatMap(log => [undefined, ...Object.keys(tokens)].map(record => {
  const found = [...keyEndCombinations(vector, record)].map(given => keyEndResult(vector, log, given)), results = {};
  for (const result of found) results[result] = (results[result] ?? 0) + 1;
  return {id: `${log}-${record ?? 'without-evidence'}`, log, ...(record && {record}), count: found.length, results,
    sha256: createHash('sha256').update(found.join('\n')).digest('hex')};
}));
writeFileSync(process.argv[2] ?? new URL('../vectors/log-key-end-rule-pairs.json', import.meta.url), JSON.stringify(vector, null, 1) + '\n');
