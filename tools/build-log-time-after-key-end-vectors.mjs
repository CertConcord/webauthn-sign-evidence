// Builds vectors/log-time-after-key-end.json: whether the time of a log checkpoint counts
// after the end of trust in the log key. The checkpoints are those of log-time-coverage.json
// and log-record-older.json,
// and only the ML-DSA-87 timestamp tokens over them are new. The token keys exist only in
// memory, so a rebuild yields new roots and new, equally valid tokens. An optional argument
// names another output file.
import {readFileSync, writeFileSync} from 'node:fs';
import {issue, newRoot, newSigner, root as firstRoot, utcTime} from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const load = name => JSON.parse(read(name));
const log = load('log-time-coverage.json');
const older = load('log-record-older.json');
const external = load('log-test-policy.json');
const operation = read('operation-evidence.json');

const validity = [utcTime('270601000000Z'), utcTime('281201000000Z')];
const secondIssuer = newRoot({validity});
const signers = {first: newSigner({serial: '20', ownKey: true}),
  second: newSigner({issuer: secondIssuer, serial: '21', ownKey: true, validity})};
const roots = {first: firstRoot.certificate, second: secondIssuer.certificate};

const FORMAT = 'synthetic-log-time-record-v1';
const current = name => log.proofs[name].checkpointNoteBase64;
const previous = name => log.proofs[name].previousCheckpointBase64;
const timeRecord = (notes, publicKeyRawHex = log.keys.log.publicKeyRawHex, format = FORMAT) =>
  ({format, publicKeyRawHex, checkpointNotesBase64: notes});
const ordinary = timeRecord([current('ordinary')]);
const text = Buffer.from(current('ordinary'), 'base64').toString('utf8');
const withoutSignature = Buffer.from(text.slice(0, text.indexOf('\n\n') + 2), 'utf8').toString('base64');
const COMMON = older.changes.find(item => item.id === 'old-key-covers').oldKey.to;
const records = Object.fromEntries(Object.entries({
  ordinary,
  fromTheText: JSON.stringify({checkpointNotesBase64: ordinary.checkpointNotesBase64,
    publicKeyRawHex: ordinary.publicKeyRawHex, format: FORMAT}, null, 2),
  endStated: {...ordinary, trustedUntil: '2050-01-01T00:00:00Z'},
  anotherTime: timeRecord([current('twoSecondsBefore')]),
  anotherKey: timeRecord([current('ordinary')], log.keys.other.publicKeyRawHex),
  withoutSignature: timeRecord([withoutSignature]),
  olderFormat: timeRecord([current('ordinary')], undefined, 'synthetic-log-checkpoint-record-v1'),
  repeatedName: JSON.stringify(ordinary).replace('"checkpointNotesBase64"',
    () => '"checkpointNotesBase64":[],"checkpointNotesBase64"'),
  previousOnly: timeRecord([previous('inThePreviousTree')]),
  largerOnly: timeRecord([current('inThePreviousTree')]),
  both: timeRecord([current('inThePreviousTree'), previous('inThePreviousTree')]),
  previousOfOrdinary: timeRecord([previous('ordinary')]),
  reaching: timeRecord([current('oneSecondBefore')]),
  // Every checkpoint of the cases that fail one of the six conditions.
  failing: timeRecord(['ordinary', 'damagedConsistencyPath', 'withoutKey', 'oneSecondBefore',
    'onlyInTheLargerTree'].map(current)),
  stored: timeRecord([older.notes['5, old 12-01T00:00:00']], older.keys.old.publicKeyRawHex),
  accepted: timeRecord([older.notes['7, old 12-10T00:00:00']], older.keys.old.publicKeyRawHex),
  commonOldKey: timeRecord([older.notes[COMMON]], older.keys.old.publicKeyRawHex),
  commonNewKey: timeRecord([older.notes[COMMON]], older.keys.new.publicKeyRawHex),
  ed25519: timeRecord([load('log-proof.json').proof.checkpointNoteBase64], external.publicKeyRawHex),
}).map(([name, value]) => [name,
  Buffer.from(typeof value === 'string' ? value : JSON.stringify(value), 'utf8')]));

const tokens = {};
let serial = 0x300;
function token(name, over, genTime = '20270501000000Z', by = 'first') {
  tokens[name] = issue(over === 'operation' ? operation : records[over], genTime,
    (serial++).toString(16).padStart(4, '0'), undefined, {signer: signers[by]});
}
for (const name of Object.keys(records)) if (!['endStated', 'reaching'].includes(name)) token(name, name);
token('operation', 'operation');
token('beforeTheDeadline', 'reaching', '20261201235958.5Z');
token('beforeTheEnd', 'ordinary', '20270531235958.999999Z');
token('atTheEnd', 'ordinary', '20270531235959Z');
token('endStated', 'endStated', '20270531235959Z');
token('atTheCheckpoint', 'ordinary', '20261130235959Z');
token('beforeTheCheckpoint', 'ordinary', '20261130235958.999999Z');
records.renewal = Buffer.from(JSON.stringify({format: 'synthetic-token-renewal-record-v1',
  tokenDerBase64: tokens.ordinary.tokenDerBase64,
  rootCertificateDerBase64: roots.first.toString('base64')}), 'utf8');
token('renewal', 'renewal', '20271101000000Z', 'second');

const END = '2027-06-01T00:00:00Z';
const after = '2027-09-01T00:00:00Z';
const source = {key: 'log', accuracyMicros: 1000000, operatorIndependent: true, trustedUntil: END};
const {accuracyMicros, ...withoutAccuracy} = source;
const {trustedUntil, ...withoutEnd} = source;
const under = (record, tokenName = record, change = {}) => ({record, chain: [{token: tokenName}],
  root: 'first', trusted: ['first', 'second'], ...change});
const item = (id, expected, validationTime, evidence, {proof = 'ordinary', timeSource = source,
  chainRule} = {}) => ({id, proof, timeSource, ...(validationTime && {validationTime}),
  ...(evidence && {evidence}), expected, ...(chainRule && {chainRule})});
const covered = (id, expected, record, tokenName, options) =>
  item(id, expected, after, under(record, tokenName), options);
const failed = (id, expected, options = {}) =>
  item(id, expected, after, under(options.record ?? 'failing'), options);
const renewed = {chain: [{token: 'ordinary'}, {token: 'renewal', record: 'renewal'}], root: 'second'};
const inPrevious = {proof: 'inThePreviousTree'};
const chain = chainRule => ({chainRule});
const FAR = '2050-01-01T00:00:00Z';
const late = 'not-before-the-deadline';
const stored = (id, use, expected, record, ends = {old: END, new: FAR}) => ({id, use,
  sources: Object.fromEntries(Object.entries(ends).map(([key, end]) => [key,
    end && {accuracyMicros: 1000000, operatorIndependent: true, trustedUntil: end}])),
  validationTime: after, ...(record && {evidence: under(record)}), expected});

const vector = {
  scope: 'Decisions on the time of a log checkpoint after the end of trust in the log key. The proofs, log keys and checkpoints of cases are those of log-time-coverage.json, and those of stored are in log-record-older.json; the log keys derive from published labels, so anyone can derive them and they are no keys to trust. A test signer issued the ML-DSA-87 timestamp tokens and chose every genTime; no TSA took part. trustedUntil is a configuration of the relying party, and the validation time is an input of the caller. The rules belong to this component.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  rules: {
    'no-validation-time': 'A caller that configures trustedUntil has a validation time.',
    'log-key-ended': 'After trustedUntil there is a token over a record with the checkpoint.',
    'time-record': 'The first token covers a log time record that can be read.',
    'log-key-not-covered': 'The record holds the public key of the log.',
    'checkpoint-not-covered': 'The record holds the exact note of the checkpoint whose time decides.',
    'token-chain': 'The chain of tokens counts at the validation time, with trustedUntil as the deadline of the first token; chainRule names the rule of timestamp-token-chain.json that fails.',
    'checkpoint-after-the-token': 'The time of the checkpoint is not after the latest time of the first token.',
  },
  rootsDerBase64: Object.fromEntries(Object.entries(roots).map(([name, value]) => [name, value.toString('base64')])),
  recordsBase64: Object.fromEntries(Object.entries(records).map(([name, value]) => [name, value.toString('base64')])),
  tokens,
  cases: [
    item('validation-at-the-time-of-the-checkpoint', 'counts', '2026-12-01T00:00:00Z'),
    item('validation-30-seconds-before-the-checkpoint', 'counts', '2026-11-30T23:59:30Z'),
    item('validation-31-seconds-before-the-checkpoint', 'proof-refused', '2026-11-30T23:59:29Z'),
    item('validation-at-the-end-of-trust', 'counts', END),
    item('validation-one-second-after-the-end-of-trust', 'log-key-ended', '2027-06-01T00:00:01Z'),
    item('no-validation-time', 'no-validation-time'),
    item('no-end-of-trust-configured', 'counts', '2050-01-01T00:00:00Z', undefined, {timeSource: withoutEnd}),
    covered('checkpoint-covered', 'counts', 'ordinary'),
    covered('token-one-microsecond-before-the-end-of-trust', 'counts', 'ordinary', 'beforeTheEnd'),
    covered('token-at-the-end-of-trust', 'token-chain', 'ordinary', 'atTheEnd', chain('after-the-deadline')),
    covered('end-of-trust-stated-in-the-record', 'token-chain', 'endStated', 'endStated', chain('after-the-deadline')),
    covered('record-from-the-text', 'counts', 'fromTheText'),
    covered('same-tree-with-another-time', 'checkpoint-not-covered', 'anotherTime'),
    covered('checkpoint-without-its-signature', 'checkpoint-not-covered', 'withoutSignature'),
    covered('another-log-key', 'log-key-not-covered', 'anotherKey'),
    covered('record-with-the-older-format', 'time-record', 'olderFormat'),
    covered('record-with-a-repeated-name', 'time-record', 'repeatedName'),
    covered('token-over-the-operation-record', 'time-record', 'operation'),
    covered('token-over-other-bytes', 'token-chain', 'ordinary', 'both', chain('token-not-verified')),
    covered('previous-checkpoint-covered', 'counts', 'previousOnly', undefined, inPrevious),
    covered('both-checkpoints-covered', 'counts', 'both', undefined, inPrevious),
    covered('only-the-larger-checkpoint-covered', 'checkpoint-not-covered', 'largerOnly', undefined, inPrevious),
    covered('only-the-previous-checkpoint-covered', 'checkpoint-not-covered', 'previousOfOrdinary'),
    covered('token-at-the-time-of-the-checkpoint', 'counts', 'ordinary', 'atTheCheckpoint'),
    covered('token-one-microsecond-before-the-checkpoint', 'checkpoint-after-the-token', 'ordinary', 'beforeTheCheckpoint'),
    item('validation-at-the-end-of-the-token-certificates', 'counts', '2027-12-01T00:00:00Z', under('ordinary')),
    item('validation-after-the-end-of-the-token-certificates', 'token-chain', '2027-12-01T00:00:01Z', under('ordinary'), chain('certificates-ended')),
    item('token-renewed', 'counts', '2028-06-01T00:00:00Z', under('ordinary', undefined, renewed)),
    item('token-root-not-trusted', 'token-chain', after, under('ordinary', undefined, {trusted: ['second']}), chain('root-not-trusted')),
    failed('covered-but-another-key-is-the-source', 'not-a-time-source', {timeSource: {...source, key: 'other'}}),
    failed('covered-but-operator-not-independent', 'operator-not-independent', {timeSource: {...source, operatorIndependent: false}}),
    failed('covered-but-ed25519-log', 'not-ml-dsa-87', {proof: 'log-proof.json', record: 'ed25519',
      timeSource: {...source, key: 'log-test-policy.json'}}),
    failed('covered-but-no-accuracy', 'accuracy-not-configured', {timeSource: withoutAccuracy}),
    failed('covered-but-accuracy-too-small', 'accuracy-below-one-second', {timeSource: {...source, accuracyMicros: 999999}}),
    failed('covered-but-proof-damaged', 'proof-refused', {proof: 'damagedConsistencyPath'}),
    failed('covered-but-content-missing', 'content-not-covered', {proof: 'withoutKey'}),
    failed('covered-but-reaches-the-deadline', 'not-before-the-deadline', {proof: 'oneSecondBefore'}),
    failed('covered-but-only-in-the-larger-tree', 'not-before-the-deadline', {proof: 'onlyInTheLargerTree'}),
    covered('covered-before-the-deadline-but-reaches-it', 'not-before-the-deadline', 'reaching', 'beforeTheDeadline', {proof: 'oneSecondBefore'}),
    failed('withdrawn-log-with-a-token', 'not-a-time-source', {timeSource: null}),
  ],
  stored: [
    stored('stored-proof-without-a-token', 'older-before', {oldKey: 'log-key-ended'}),
    stored('stored-checkpoint-covered', 'older-before', {oldKey: 'counts'}, 'stored'),
    stored('only-the-accepted-checkpoint-covered', 'older-before', {oldKey: 'checkpoint-not-covered'}, 'accepted'),
    stored('old-key-ended-new-key-trusted', 'old-key-covers', {oldKey: 'log-key-ended', newKey: late}),
    stored('old-key-trusted-new-key-ended', 'old-key-covers', {oldKey: 'counts', newKey: late}, undefined, {old: FAR, new: END}),
    stored('old-key-ended-and-covered', 'old-key-covers', {oldKey: 'counts', newKey: late}, 'commonOldKey'),
    stored('covered-with-the-new-key', 'old-key-covers', {oldKey: 'log-key-not-covered', newKey: late}, 'commonNewKey'),
    stored('new-key-ended', 'new-key-covers', {oldKey: 'not-a-time-source', newKey: 'log-key-ended'}, undefined, {old: null, new: END}),
  ],
};
writeFileSync(process.argv[2] ?? new URL('../vectors/log-time-after-key-end.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n');
