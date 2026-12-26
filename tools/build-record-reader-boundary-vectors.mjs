// Builds vectors/record-reader-boundaries.json: changed copies of stored records, proof
// artifacts and log policies whose nesting, length or type of a value is at a boundary. It makes
// no signature, so a rebuild yields the same bytes. An optional argument names another output
// file.
import {writeFileSync} from 'node:fs';

const arrays = levels => [['[', levels], [']', levels]];
const objects = levels => [['{"a":', levels], '1', ['}', levels]];
const integer = ['12345678901234567890'];
const unused = ['unused'];
const LONG = 16_000_000, LONG_BASE64 = 8_000_000;

const documents = {
  operation: {vector: 'operation-evidence.json'},
  renewal: {vector: 'first-token-renewal.json', member: ['covered', 'snapshotRootAndJwsKey', 'bytesBase64']},
  checkpoint: {vector: 'log-checkpoint-coverage.json', member: ['covered', 'bothCheckpoints', 'bytesBase64']},
  logTime: {vector: 'log-time-after-key-end.json', member: ['recordsBase64', 'ed25519']},
  tokenRenewal: {vector: 'classical-evidence-at-a-validation-time.json', member: ['recordsBase64', 'bothRenewed']},
  outer: {vector: 'log-proof.json', member: ['newFrozenOuterSnapshotBase64']},
  later: {vector: 'log-proof.json', member: ['newFrozenOuterSnapshotBase64']},
  artifact: {vector: 'log-proof.json', member: ['proofArtifactBase64']},
};
const used = {
  operation: [['signingOperation', 'signatureHex'], ['signingOperation', 'tbsHex'], ['keyGeneration', 'cosePublicKeyHex']],
  renewal: [['outerSnapshotBase64'], ['timestampRootCertificateDerBase64'], ['jwsPublicKeySpkiDerBase64']],
  checkpoint: [['publicKeyRawHex'], ['checkpointNotesBase64', 0]],
  logTime: [['publicKeyRawHex'], ['checkpointNotesBase64', 0]],
  tokenRenewal: [['tokenDerBase64'], ['rootCertificateDerBase64']],
};
const item = document => (id, at, value, expected) => ({id, document, at, value, expected});
const operation = item('operation'), checkpoint = item('checkpoint'), artifact = item('artifact');

const records = [
  ...Object.entries(used).flatMap(([document, places]) => places.map(at => {
    const name = at.findLast(part => typeof part === 'string');
    return item(document)(`${document}-integer-as-${name}`, at, integer,
      name.includes('Hex') ? 'record-hex' : 'record-base64');
  })),
  ...['signingOperation', 'keyGeneration'].flatMap(name =>
    Object.entries({null: 'null', text: '"signatureHex"', number: '1', true: 'true', array: '[]'})
      .map(([word, text]) => operation(`${name}-${word}`, [name], [text], 'record-hex'))),
  ...Object.keys(used).flatMap(document => [
    item(document)(`${document}-depth-64`, unused, arrays(63), 'read'),
    item(document)(`${document}-depth-65`, unused, arrays(64), 'record-depth')]),
  operation('objects-depth-64', unused, objects(63), 'read'),
  operation('objects-depth-65', unused, objects(64), 'record-depth'),
  operation('siblings-of-depth-64', unused, ['[', ['['.repeat(62) + ']'.repeat(62) + ',', 100], '0]'], 'read'),
  operation('siblings-and-one-of-depth-65', unused, ['[', ['[],', 100], ...arrays(63), ']'], 'record-depth'),
  operation('many-siblings', unused, ['[', ['[],', 1000], '0]'], 'read'),
  operation('brackets-inside-a-string', unused, ['"', ['[', 1000], '"'], 'read'),
  operation('brackets-after-an-escaped-quote', unused, ['"\\"', ['[', 1000], '"'], 'read'),
  operation('escaped-backslash-before-the-end-of-a-string', unused, ['["\\\\",', ...arrays(63), ']'], 'record-depth'),
  operation('escaped-backslash-and-depth-64', unused, ['["\\\\",', ...arrays(62), ']'], 'read'),
  operation('unclosed-depth-64', unused, [['[', 63]], 'record-json'),
  operation('unclosed-depth-65', unused, [['[', 64]], 'record-depth'),
  operation('depth-65-and-a-repeated-name', unused, [...arrays(64), ',"unused":1'], 'record-depth'),
  operation('depth-20000', unused, arrays(20_000), 'record-depth'),
  operation('depth-1000000', unused, arrays(1_000_000), 'record-depth'),
  operation('objects-depth-1000000', unused, objects(1_000_000), 'record-depth'),
  operation('root-array-depth-64', [], arrays(64), 'record-object'),
  operation('root-array-depth-65', [], arrays(65), 'record-depth'),
  checkpoint('notes-depth-64', ['checkpointNotesBase64'], arrays(63), 'record-base64'),
  checkpoint('notes-depth-65', ['checkpointNotesBase64'], arrays(64), 'record-depth'),
  checkpoint('another-format-and-depth-65', ['format'], arrays(64), 'record-depth'),
  operation('long-string', unused, ['"', ['a', LONG], '"'], 'read'),
  operation('long-string-of-escapes', unused, ['"', ['\\n', LONG], '"'], 'read'),
  operation('long-string-of-escaped-quotes', unused, ['"', ['\\"', LONG], '"'], 'read'),
  operation('long-name', unused, ['{"', ['a', LONG], '":1}'], 'read'),
  operation('long-name-repeated', unused, ['{"', ['a', LONG], '":1,"', ['a', LONG], '":2}'], 'record-repeated-name'),
  operation('integer-of-5000-digits', unused, [['9', 5000]], 'read'),
];

const log = ['unverifiedLogArtifactBase64'];
const outer = ['outer', 'later'].flatMap(document => {
  const one = item(document);
  return [
    ...['format', 'compactJwsBase64', 'timestampRequestDerBase64', 'timestampResponseDerBase64', ...log]
      .map(name => one(`${document}-${name}-depth-100000`, [name], arrays(100_000), 'outer-value')),
    one(`${document}-objects-depth-100000`, log, objects(100_000), 'outer-value'),
    one(`${document}-long-log-base64`, log, ['"', ['A', LONG_BASE64], '"'], 'read'),
    one(`${document}-long-log-string`, log, ['"', ['A', LONG], '"'], 'read'),
    one(`${document}-long-log-not-canonical`, log, ['"', ['A', LONG_BASE64], 'A"'], 'outer-base64'),
    one(`${document}-long-name`, unused, ['null,"', ['a', LONG], '":null'], 'outer-names')];
});

const fields = ['checkpointNoteBase64', 'entryBundleBase64', 'levelZeroTileBase64'];
const paths = ['inclusionPathHex', 'consistencyPathHex'];
const surrogate = ['"\\ud800"'];
const artifacts = [
  ...['entryIndex', 'format', 'entryBundleBase64', ...paths].map(name =>
    artifact(`${name}-depth-65`, [name], arrays(64), 'artifact-depth')),
  ...paths.map(name => artifact(`${name}-depth-64`, [name], arrays(63), 'artifact-path')),
  ...[9000, 60_000].map(levels => artifact(`inclusionPathHex-depth-${levels}`, ['inclusionPathHex'],
    arrays(levels), 'artifact-depth')),
  artifact('objects-depth-20000', ['entryIndex'], objects(20_000), 'artifact-depth'),
  ...['2.0', '1.0', '2e0'].map(text => artifact(`index-${text}`, ['entryIndex'], [text], 'artifact-index')),
  artifact('format-lone-surrogate', ['format'], surrogate, 'artifact-format'),
  ...fields.map(name => artifact(`${name}-lone-surrogate`, [name], surrogate, 'artifact-base64')),
  ...paths.map(name => artifact(`${name}-lone-surrogate`, [name, 0], surrogate, 'artifact-path')),
];
const empty = fields.map((name, i) => ({...artifact(`${name}-empty`, [name], ['""'],
  ['checkpoint-size', 'entry-count', 'tile-width'][i]), restored: true}));

const policies = ['tiled', 'older'].flatMap(call => [
  ...Object.entries({null: null, true: true, zero: 0, empty: '', ed25519: 'ed25519', 'ml-dsa-65': 'ml-dsa-65',
    uppercase: 'ML-DSA-87', array: ['ml-dsa-87']}).map(([word, value]) => ({id: `${call}-scheme-${word}`, call,
    log: 'ed25519-external', member: 'signatureScheme', value, expected: 'log-scheme'})),
  {id: `${call}-scheme-absent`, call, log: 'ed25519-external', member: 'signatureScheme', expected: 'read'},
  {id: `${call}-scheme-stated`, call, log: 'ed25519-external', member: 'signatureScheme', value: 'ed25519-external', expected: 'read'},
  ...['ed25519-external', 'ml-dsa-87'].flatMap(name => [['keyIdHex', 'log-key-id'], ['publicKeyRawHex', 'log-key']].map(
    ([member, expected]) => ({id: `${call}-${name}-without-${member}`, call, log: name, member, expected})))]);

const vector = {
  scope: 'Changed copies of synthetic records, proof artifacts and log policies of earlier vectors, with a value at a boundary of nesting, length or type. No signature was made for them, and no token is given for the changed records. The rules belong to this component.',
  documents,
  rules: {
    'record-depth': 'Arrays and objects in a covered record are nested at most 64 levels deep. The record is level 1.',
    'record-json': 'The record is one JSON text with nothing after it but whitespace.',
    'record-object': 'The JSON text is an object.',
    'record-repeated-name': 'No object in the record has two members of the same name after escapes.',
    'record-hex': 'A hex value that the caller uses is a string of pairs of lowercase digits.',
    'record-base64': 'A base64 value that the caller uses is a string in its only canonical form.',
    'outer-value': 'A member of an outer record is a string or null.',
    'outer-names': 'An outer record has exactly its five members.',
    'outer-base64': 'A base64 member of an outer record is in its only canonical form.',
    'artifact-depth': 'Arrays and objects in a proof artifact are nested at most 64 levels deep.',
    'artifact-index': 'The entry index is written as an integer without a fraction or an exponent.',
    'artifact-format': 'The format member has the name of the format.',
    'artifact-base64': 'A base64 member is in its only canonical form.',
    'artifact-path': 'A node of a path is 32 bytes in lowercase hex.',
    'checkpoint-size': 'A checkpoint has at least one byte.',
    'entry-count': 'The entry bundle has every entry of its tile.',
    'tile-width': 'The tile has the hash of every entry.',
    'log-scheme': 'The signature scheme of a log policy is absent, ed25519-external or ml-dsa-87.',
    'log-key-id': 'A log policy has the ID of the log key.',
    'log-key': 'A log policy has the log key.',
  },
  records, outer, artifacts, empty, policies,
};
const lines = JSON.stringify(vector, (key, value) => Array.isArray(value) && key !== '' && typeof value[0] === 'object' &&
  value[0] !== null && Object.hasOwn(value[0], 'id') ? value.map(entry => JSON.stringify(entry)) : value, 2)
  .replace(/^( {4})("(?:[^"\\]|\\.)*")(,?)$/gm, (line, space, text, comma) =>
    text.startsWith('"{') ? space + JSON.parse(text) + comma : line);
writeFileSync(process.argv[2] ?? new URL('../vectors/record-reader-boundaries.json', import.meta.url), lines + '\n');
