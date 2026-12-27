// Builds vectors/record-form-boundaries.json: the white space, hex values and empty values of the
// records that tokens cover, the members of an outer record and the parts of a later record. Four
// decisions of example callers have a valid ML-DSA-87 token over a record with or without a
// checkpoint note. The token keys exist only in memory, so a rebuild yields new, equally valid
// tokens. An optional argument names another output file.
import {readFileSync, writeFileSync} from 'node:fs';
import {issue, root} from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const load = name => JSON.parse(read(name));
const bytes = value => Buffer.from(value, 'base64');
const boundaries = load('record-reader-boundaries.json');
const documents = Object.fromEntries(['operation', 'renewal', 'checkpoint', 'logTime', 'tokenRenewal']
  .map(name => [name, boundaries.documents[name]]));
const stored = name => {
  const {vector: file, member} = documents[name];
  return JSON.parse(member === undefined ? read(file) :
    bytes(member.reduce((value, key) => value[key], load(file))));
};

const HEX = [
  ['operation', ['signingOperation', 'signatureHex']], ['operation', ['signingOperation', 'tbsHex']],
  ['operation', ['keyGeneration', 'cosePublicKeyHex']], ['checkpoint', ['publicKeyRawHex']],
  ['logTime', ['publicKeyRawHex']],
];
const BASE64 = [
  ['renewal', ['outerSnapshotBase64']], ['renewal', ['timestampRootCertificateDerBase64']],
  ['renewal', ['jwsPublicKeySpkiDerBase64']], ['checkpoint', ['checkpointNotesBase64', 0]],
  ['logTime', ['checkpointNotesBase64', 0]], ['tokenRenewal', ['tokenDerBase64']],
  ['tokenRenewal', ['rootCertificateDerBase64']],
];
const nameOf = at => at.findLast(part => typeof part === 'string');
const valueAt = (document, at) => at.reduce((value, key) => value[key], stored(document));
const around = (id, before, after, expected) =>
  ({id, document: 'operation', at: ['unused'], value: '0', before, after, expected});
const unused = (id, value, expected) => ({id, document: 'operation', at: ['unused'], value, expected});
const digits = (document, at, characters) => JSON.stringify(characters + valueAt(document, at).slice(2));
const records = [
  around('json-white-space-around', ' \t\n\r', ' \t\n\r', 'read'),
  unused('no-break-space-in-a-string', '"\u00a0"', 'read'),
  ...[['form-feed', '\f'], ['vertical-tab', '\v'], ['no-break-space', '\u00a0'], ['line-separator', '\u2028']]
    .flatMap(([name, space]) => [
      around(name + '-before-the-object', space, '', 'record-json'),
      around(name + '-after-the-object', '', space, 'record-json')]),
  around('byte-order-mark-after-the-object', '', '\ufeff', 'record-json'),
  unused('no-break-space-before-a-colon', '{"a"\u00a0:1}', 'record-json'),
  unused('ideographic-space-after-a-colon', '{"a":\u30001}', 'record-json'),
  unused('form-feed-after-a-comma', '[1,\f2]', 'record-json'),
  unused('next-line-in-an-empty-array', '[\u0085]', 'record-json'),
  ...HEX.flatMap(([document, at]) => {
    const item = (name, value) => ({id: `${document}-${nameOf(at)}-${name}`, document, at, value,
      expected: 'record-hex'});
    return [
      item('with-a-line-feed-at-the-end', JSON.stringify(valueAt(document, at) + '\n')),
      item('with-arabic-digits', digits(document, at, '\u0661\u0662')),
      item('empty', '""')];
  }),
  {id: 'operation-signatureHex-with-fullwidth-digits', document: 'operation', at: HEX[0][1],
    value: digits(...HEX[0], '\uff11\uff12'), expected: 'record-hex'},
  ...BASE64.map(([document, at]) => ({id: `${document}-${nameOf(at)}-empty`, document, at, value: '""',
    expected: 'record-base64'})),
  ...['checkpoint', 'logTime'].map(document => ({id: document + '-without-notes', document,
    at: ['checkpointNotesBase64'], value: '[]', expected: 'read-without-notes'})),
];

// The two example callers. Only the array of notes differs between the two records of each.
const log = load('log-time-coverage.json');
const decidedNote = log.proofs.ordinary.checkpointNoteBase64;
const timeRecord = {format: 'synthetic-log-time-record-v1', publicKeyRawHex: log.keys.log.publicKeyRawHex,
  checkpointNotesBase64: [decidedNote]};
const covered = Object.fromEntries(Object.entries({
  logTimeWithTheNote: timeRecord,
  logTimeWithoutNotes: {...timeRecord, checkpointNotesBase64: []},
  checkpointsWithTheNotes: stored('checkpoint'),
  checkpointsWithoutNotes: {...stored('checkpoint'), checkpointNotesBase64: []},
}).map(([name, value]) => [name, Buffer.from(JSON.stringify(value), 'utf8')]));
const genTimes = {logTime: '20270501000000Z', checkpoints: '20261201000000Z'};
const tokens = Object.fromEntries(Object.entries(covered).map(([name, value], index) => [name,
  issue(value, genTimes[name.startsWith('logTime') ? 'logTime' : 'checkpoints'], '0' + (0x700 + index).toString(16))]));
const caller = (id, name, record, expected) => ({id, caller: name,
  evidence: {record, chain: [{token: record}], root: 'root', trusted: ['root']}, expected});
const both = counts => ({previous: counts, current: counts});

const outerFormat = 'synthetic-outer-evidence-byte-record-v1';
const FIELDS = {request: 'timestampRequestDerBase64', response: 'timestampResponseDerBase64',
  log: 'unverifiedLogArtifactBase64'};
const members = {format: outerFormat, compactJwsBase64: 'QQ==', timestampRequestDerBase64: 'Qg==',
  timestampResponseDerBase64: 'Qw==', unverifiedLogArtifactBase64: 'RA=='};
const whole = change => JSON.stringify({...members, ...change});
const withMember = (text, member) => `${text.slice(0, -1)},${member}}`;
const outerCase = (id, text, expected) => ({id, text, expected});
const twice = value => withMember(whole(), `"compactJwsBase64":"${value}"`);
const outer = [
  outerCase('response-and-log', whole(), 'read'),
  outerCase('response-without-log', whole({[FIELDS.log]: null}), 'read'),
  outerCase('neither-response-nor-log', whole({[FIELDS.response]: null, [FIELDS.log]: null}), 'read'),
  outerCase('jws-twice-with-one-value', twice('QQ=='), 'outer-repeated-name'),
  outerCase('jws-twice-with-two-values', twice('RQ=='), 'outer-repeated-name'),
  outerCase('jws-twice-with-an-escaped-name',
    withMember(whole(), '"compact\\u004awsBase64":"QQ=="'), 'outer-repeated-name'),
  outerCase('log-twice', withMember(whole({[FIELDS.log]: null}), `"${FIELDS.log}":"RA=="`), 'outer-repeated-name'),
  outerCase('log-without-response', whole({[FIELDS.response]: null}), 'outer-log-without-response'),
  outerCase('byte-order-mark', '\ufeff' + whole(), 'outer-bom'),
  ...Object.entries(FIELDS).flatMap(([name, member]) => [
    ['with-four-spare-bits', 'Qh=='], ['with-two-spare-bits', 'QUJ='], ['without-two-equals-signs', 'Qg'],
    ['without-one-equals-sign', 'QUI'], ['empty', ''],
  ].map(([change, value]) => outerCase(`${name}-${change}`, whole({[member]: value}), 'outer-base64'))),
];

const field = value => {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(value.length);
  return Buffer.concat([length, value]);
};
const NONE = Buffer.alloc(0);
const laterCase = (id, expected, {magic = 'CCS2', snapshot = whole(), after = NONE} = {}) => ({id,
  base64: Buffer.concat([Buffer.from(magic, 'ascii'), field(Buffer.from(snapshot, 'utf8')), field(NONE),
    field(NONE), after]).toString('base64'), expected});
const later = [
  laterCase('snapshot-alone', 'read'),
  laterCase('later-format-ccs1', 'later-format', {magic: 'CCS1'}),
  laterCase('later-format-lowercase', 'later-format', {magic: 'ccs2'}),
  laterCase('one-byte-after-the-last-field', 'later-trailing', {after: Buffer.alloc(1)}),
  laterCase('fourth-empty-field', 'later-trailing', {after: field(NONE)}),
  laterCase('snapshot-without-response-and-log', 'later-snapshot-fields',
    {snapshot: whole({[FIELDS.response]: null, [FIELDS.log]: null})}),
  laterCase('snapshot-without-log', 'later-snapshot-fields', {snapshot: whole({[FIELDS.log]: null})}),
  laterCase('snapshot-with-a-repeated-name', 'outer-repeated-name', {snapshot: twice('QQ==')}),
  laterCase('snapshot-with-a-byte-order-mark', 'outer-bom', {snapshot: '\ufeff' + whole()}),
];

const vector = {
  scope: 'Synthetic records at the boundaries of their form. A test signer issued the four ML-DSA-87 timestamp tokens and chose every genTime; no TSA took part. The outer records hold single letters in place of a JWS, a request, a response and a log artifact.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  rules: {
    'record-json': 'The record is one JSON text with nothing around it or in it but the white space of RFC 8259: space, tab, line feed and carriage return.',
    'record-hex': 'A hex value that the caller uses has one or more pairs of the digits 0 to 9 and a to f and nothing else.',
    'record-base64': 'A base64 value that the caller uses is not empty and is in its only canonical form.',
    'checkpoint-not-covered': 'The record holds the exact note of the checkpoint whose time decides.',
    'outer-repeated-name': 'No two members of an outer record have the same name after escapes.',
    'outer-log-without-response': 'An outer record with a log artifact has a response.',
    'outer-bom': 'An outer record does not start with U+FEFF.',
    'outer-base64': 'A member that is not null is nonempty canonical base64 with padding.',
    'later-format': 'A later record starts with the bytes CCS2.',
    'later-trailing': 'Nothing follows the third field of a later record.',
    'later-snapshot-fields': 'The outer record in a later record has a response and a log artifact.',
  },
  documents,
  records,
  rootsDerBase64: {root: root.certificate.toString('base64')},
  recordsBase64: Object.fromEntries(Object.entries(covered).map(([name, value]) => [name, value.toString('base64')])),
  tokens,
  decided: {noteBase64: decidedNote, publicKeyRawHex: timeRecord.publicKeyRawHex,
    time: log.proofs.ordinary.time, trustedUntil: '2027-06-01T00:00:00Z',
    validationTime: '2027-09-01T00:00:00Z'},
  callers: [
    caller('log-time-record-with-the-note', 'logTime', 'logTimeWithTheNote', 'counts'),
    caller('log-time-record-without-notes', 'logTime', 'logTimeWithoutNotes', 'checkpoint-not-covered'),
    caller('checkpoint-record-with-the-notes', 'checkpoints', 'checkpointsWithTheNotes', both(true)),
    caller('checkpoint-record-without-notes', 'checkpoints', 'checkpointsWithoutNotes', both(false)),
  ],
  outer,
  later,
};
// Every character outside ASCII is written as an escape, so that it can be seen.
const written = JSON.stringify(vector, null, 2).replace(/[\u007f-\uffff]/g,
  character => '\\u' + character.charCodeAt(0).toString(16).padStart(4, '0'));
writeFileSync(process.argv[2] ?? new URL('../vectors/record-form-boundaries.json', import.meta.url),
  written + '\n');
