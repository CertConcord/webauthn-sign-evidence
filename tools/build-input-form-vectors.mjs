// Builds vectors/input-form-rejections.json: inputs with a wrong form for the reference
// modules, each with the name of the rule that refuses it, and accepted inputs next to the
// limits. New ML-DSA-87 checkpoint signatures use the published seed label of
// log-ml-dsa-87-checkpoint.json, so the private key is public. The keys of the timestamp
// tokens exist only in memory. ML-DSA-87 signing is hedged, so a rebuild yields new,
// equally valid signatures and tokens. An optional argument names another output file.
import {createHash, createPrivateKey, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {mlDsa87SignedNoteKeyId} from '../reference/log-proof.mjs';
import {digest, hex as der, issue, oid, root as tokenRoot, signedAttribute} from './synthetic-timestamp.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const checkpoint = load('log-ml-dsa-87-checkpoint.json');
const operation = load('operation-evidence.json');
const base64 = value => Buffer.from(value, 'base64');
const hex = value => Buffer.from(value.replaceAll(' ', ''), 'hex');
const lines = value => base64(value).toString('utf8').split('\n');
const [origin, , root, , currentLine] = lines(checkpoint.currentCheckpointBase64);
const previousRoot = lines(checkpoint.previousCheckpointBase64)[2];

const key = createPrivateKey({key: Buffer.concat([
  hex('3034020100300b060960864801650304031304228020'),
  createHash('sha256').update(checkpoint.mlDsa87SeedLabel, 'utf8').digest()]),
format: 'der', type: 'pkcs8'});
const u64 = value => {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes;
};
const keyId = name => mlDsa87SignedNoteKeyId(name, hex(checkpoint.publicKeyRawHex));
function signatureLine(name, size, rootBytes, timestamp) {
  const encoded = Buffer.from(name, 'utf8');
  const opaque = Buffer.concat([Buffer.from([encoded.length]), encoded]);
  const message = Buffer.concat([Buffer.from('subtree/v1\n\0', 'ascii'), opaque,
    u64(timestamp), opaque, u64(0), u64(size), rootBytes]);
  return `— ${name} ${Buffer.concat([keyId(name), u64(timestamp), sign(null, message, key)])
    .toString('base64')}`;
}
const accepted = (id, input) => ({id, result: 'accepted', ...input});
const refused = (id, rule, input) => ({id, result: 'refused', rule, ...input});

// Checkpoint notes. {name} stands for a signature line, and {note:name} for a whole note
// of another vector.
const root31 = base64(root).subarray(0, 31);
const root33 = Buffer.concat([base64(root), Buffer.alloc(1)]);
const longest = 'a'.repeat(255);
const tooLong = 'a'.repeat(256);
// A key name with a character that the Unicode property White_Space and the class \s of
// JavaScript treat differently. The ninth snapshot used \s, so its result was the other one.
const names = {u0085: 'example.com/a\u0085b', uFEFF: 'example.com/a\ufeffb'};
const signatureLines = {
  current: currentLine,
  root31: signatureLine(origin, 5, root31, checkpoint.currentTimestamp),
  root33: signatureLine(origin, 5, root33, checkpoint.currentTimestamp),
  longestOrigin: signatureLine(longest, 5, base64(root), checkpoint.currentTimestamp),
  longestOriginPrevious: signatureLine(longest, 3, base64(previousRoot), checkpoint.previousTimestamp),
  ...Object.fromEntries(Object.entries(names).flatMap(([id, name]) => [
    [id, signatureLine(name, 5, base64(root), checkpoint.currentTimestamp)],
    [id + 'Previous', signatureLine(name, 3, base64(previousRoot), checkpoint.previousTimestamp)],
  ])),
};
const text = (size, rootText, ...more) => [origin, size, rootText, ...more, ''].join('\n');
const signed = `${text('5', root)}\n{current}\n`;
const others = count => Array.from({length: count}, (_, i) => `— other${i} AAAAAA==\n`).join('');
const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const spareBits = `${root.slice(0, -2)}${alphabet[alphabet.indexOf(root.at(-2)) + 1]}=`;
const edNote = '{note:ed25519}';
const note = (id, rule, value) => refused(id, rule, {note: value});
// The Ed25519 signature does not cover the key name, so the old signatures stay valid.
const edPolicy = load('log-test-policy.json');
const edNotes = [load('log-proof.json').proof.checkpointNoteBase64, edPolicy.previousCheckpointBase64]
  .map(value => base64(value).toString('utf8'));
const renamed = (value, name) => value.replace(`— ${edPolicy.keyName} `, `— ${name} `);
const nameCases = Object.entries(names).flatMap(([id, name]) => {
  const result = (suffix, input) => ({...(id === 'u0085' ? refused(`${id}-${suffix}`, 'signature-line', input) :
    accepted(`${id}-${suffix}`, input)), ninthSnapshot: id === 'u0085' ? 'accepted' : 'refused'});
  const other = `— a${name.at(-2)}b AAAAAA==\n`;
  return [
    result('in-an-unknown-key-name', {note: signed + other}),
    result('in-the-trusted-key-name', {
      note: `${name}\n5\n${root}\n\n{${id}}\n`,
      policy: {origin: name, keyName: name, keyIdHex: keyId(name).toString('hex')},
      previousNote: `${name}\n3\n${previousRoot}\n\n{${id}Previous}\n`}),
    {...result('in-an-unknown-key-name-ed25519', {note: edNote + other}), log: 'ed25519-external'},
    {...result('in-the-trusted-key-name-ed25519', {note: renamed(edNotes[0], name),
      policy: {keyName: name}, previousNote: renamed(edNotes[1], name)}), log: 'ed25519-external'},
  ];
});
const checkpointNotes = [
  ...nameCases,
  accepted('three-lines-one-signature', {note: signed}),
  accepted('sixteen-signatures', {note: signed + others(15)}),
  note('seventeen-signatures', 'signature-count', signed + others(16)),
  accepted('origin-of-255-bytes', {
    note: `${longest}\n5\n${root}\n\n{longestOrigin}\n`,
    policy: {origin: longest, keyName: longest, keyIdHex: keyId(longest).toString('hex')},
    previousNote: `${longest}\n3\n${previousRoot}\n\n{longestOriginPrevious}\n`}),
  // One length byte cannot state 256, so no valid signature exists.
  refused('origin-of-256-bytes', 'origin-length', {
    note: `${tooLong}\n5\n${root}\n\n— ${tooLong} ${Buffer.concat([keyId(tooLong),
      u64(checkpoint.currentTimestamp), Buffer.alloc(4627, 1)]).toString('base64')}\n`,
    policy: {origin: tooLong, keyName: tooLong, keyIdHex: keyId(tooLong).toString('hex')}}),
  accepted('delete-character-in-another-line', {note: signed + '— a\u007fb AAAAAA==\n'}),
  note('u001f-in-another-line', 'control-character', signed + '— a\u001fb AAAAAA==\n'),
  note('nul-in-another-line', 'control-character', signed + '— a\u0000b AAAAAA==\n'),
  note('tab-in-the-origin', 'control-character', signed.replace('/', '\t')),
  note('carriage-returns', 'control-character', signed.replaceAll('\n', '\r\n')),
  note('last-byte-is-no-newline', 'note-end', signed.slice(0, -1) + 'x'),
  note('no-blank-line', 'note-end', text('5', root)),
  note('no-signature-line', 'signature-line', text('5', root) + '\n'),
  note('hyphen-for-the-dash', 'signature-line', signed + '- other AAAAAA==\n'),
  note('plus-in-a-key-name', 'signature-line', signed + '— a+b AAAAAA==\n'),
  note('space-in-a-key-name', 'signature-line', signed + '— a b AAAAAA==\n'),
  note('unknown-key-with-three-bytes', 'signature-key-id', signed + '— other AAAA\n'),
  note('unknown-key-with-spare-bits', 'signature-base64', signed + '— other AAAAAB==\n'),
  note('unknown-key-without-padding', 'signature-base64', signed + '— other AAAAAA\n'),
  note('trusted-key-id-only', 'trusted-signature', `${text('5', root)}\n— ${origin} ${
    keyId(origin).toString('base64')}\n`),
  ...Object.entries({'leading-zero': '05', 'plus-sign': '+5', fraction: '5.0', exponent: '5e0',
    hexadecimal: '0x5', 'space-before': ' 5', 'space-after': '5 ', negative: '-5'}).map(([id, size]) =>
    note(`size-${id}`, 'size-decimal', `${text(size, root)}\n{current}\n`)),
  note('size-zero', 'size-range', `${text('0', root)}\n{current}\n`),
  note('size-2-to-the-53', 'size-range', `${text('9007199254740992', root)}\n{current}\n`),
  note('two-lines', 'text-lines', `${origin}\n5\n\n{current}\n`),
  note('empty-origin-line', 'text-lines', `\n5\n${root}\n\n{current}\n`),
  note('empty-size-line', 'text-lines', `${text('', root)}\n{current}\n`),
  note('empty-extension-line', 'text-lines', `${text('5', root, '', 'x')}\n{current}\n`),
  note('root-with-spare-bits', 'root-base64', `${text('5', spareBits)}\n{current}\n`),
  note('root-without-padding', 'root-base64', `${text('5', root.slice(0, -1))}\n{current}\n`),
  note('root-of-31-bytes', 'root-length', `${text('5', root31.toString('base64'))}\n{root31}\n`),
  note('root-of-33-bytes', 'root-length', `${text('5', root33.toString('base64'))}\n{root33}\n`),
  ...[
    accepted('ed25519-with-another-line', {note: edNote + '— other AAAAAA==\n'}),
    note('ed25519-hyphen-for-the-dash', 'signature-line', edNote + '- other AAAAAA==\n'),
    note('ed25519-unknown-key-with-three-bytes', 'signature-key-id', edNote + '— other AAAA\n'),
  ].map(item => ({...item, log: 'ed25519-external'})),
];

// Changed fields of a policy or a proof of the five-entry log. null for a whole value
// replaces it.
const {inclusionPathHex, entryBundleBase64} = load('log-proof.json').proof;
const both = (id, rule, change) => ['ml-dsa-87', 'ed25519-external'].map(log =>
  refused(`${log === 'ml-dsa-87' ? '' : 'ed25519-'}${id}`, rule[log] ?? rule, {log, ...change(log)}));
const policyOf = log => log === 'ml-dsa-87' ? checkpoint : load('log-test-policy.json');
const keyRule = {'ml-dsa-87': 'ml-dsa-87-key-hex', 'ed25519-external': 'ed25519-key-hex'};
const upperIds = log => policyOf(log).keyIdHex.toUpperCase();
const logInputs = [
  ...both('key-id-in-uppercase', 'key-id-hex', log => ({policy: {keyIdHex: upperIds(log)}})),
  ...both('key-id-of-nine-digits', 'key-id-hex', log => ({policy: {keyIdHex: policyOf(log).keyIdHex + '0'}})),
  ...both('key-id-in-an-array', 'key-id-hex', log => ({policy: {keyIdHex: [policyOf(log).keyIdHex]}})),
  ...both('key-in-uppercase', keyRule, log => ({policy: {publicKeyRawHex: policyOf(log).publicKeyRawHex.toUpperCase()}})),
  ...both('key-in-an-array', keyRule, log => ({policy: {publicKeyRawHex: [policyOf(log).publicKeyRawHex]}})),
  ...both('origin-missing', 'proof-and-policy', () => ({policy: {origin: null}})),
  ...both('key-name-missing', 'proof-and-policy', () => ({policy: {keyName: null}})),
  ...both('index-is-a-string', 'entry-index', () => ({proof: {entryIndex: '2'}})),
  ...both('index-negative', 'entry-index', () => ({proof: {entryIndex: -1}})),
  ...both('index-is-the-tree-size', 'entry-index', () => ({proof: {entryIndex: 5}})),
  ...both('index-with-a-fraction', 'entry-index', () => ({proof: {entryIndex: 1.5}})),
  ...both('node-in-uppercase', 'node-hex', () => ({proof: {inclusionPathHex:
    [inclusionPathHex[0].toUpperCase(), ...inclusionPathHex.slice(1)]}})),
  ...both('node-in-an-array', 'node-hex', () => ({proof: {inclusionPathHex:
    [[inclusionPathHex[0]], ...inclusionPathHex.slice(1)]}})),
  ...both('path-is-an-object', 'path-array', () => ({proof: {inclusionPathHex:
    {...inclusionPathHex, length: inclusionPathHex.length}}})),
  ...both('one-byte-after-the-last-entry', 'entry-length-field', () => ({proof: {entryBundleBase64:
    Buffer.concat([base64(entryBundleBase64), Buffer.alloc(1)]).toString('base64')}})),
  ...[undefined, 'older'].flatMap(call => ['proof', 'policy'].flatMap(name => [null, 'text'].map(value =>
    refused(`${call ? 'older-' : ''}${name}-is-${value === null ? 'null' : 'a-string'}`,
      'proof-and-policy', {log: 'ml-dsa-87', ...(call && {call}), [name]: value})))),
];

const entries = [
  accepted('u007f', {hex: '7f'}),
  refused('empty', 'jws-ascii', {hex: ''}),
  refused('byte-80', 'jws-ascii', {hex: '6580'}),
];

// Changed fields of the proof artifact of log-proof.json, or a whole other text.
const artifact = (id, rule, change) => refused(id, rule, change);
const proofArtifacts = [
  accepted('unchanged', {change: {}}),
  artifact('null', 'artifact-form', {text: 'null'}),
  artifact('another-format', 'artifact-form', {change: {format: 'synthetic-one-partial-tile-proof-v2'}}),
  ...Object.entries({negative: -1, fraction: 1.5, string: '2'}).map(([id, entryIndex]) =>
    artifact(`index-${id}`, 'artifact-form', {change: {entryIndex}})),
  ...['inclusionPathHex', 'consistencyPathHex'].map(name =>
    artifact(`${name}-is-null`, 'artifact-form', {change: {[name]: null}})),
  artifact('node-in-uppercase', 'node-hex', {change: {inclusionPathHex: ['AB'.repeat(32)]}}),
  artifact('note-is-null', 'note-base64', {change: {checkpointNoteBase64: null}}),
  artifact('note-with-spare-bits', 'note-base64', {change: {checkpointNoteBase64: 'QR=='}}),
];

// Outer records with one-byte fields.
const outer = {format: 'synthetic-outer-evidence-byte-record-v1', compactJwsBase64: 'QQ==',
  timestampRequestDerBase64: 'Qg==', timestampResponseDerBase64: 'Qw==',
  unverifiedLogArtifactBase64: 'RA=='};
const outerText = JSON.stringify(outer);
const outerForm = (id, rule, change) => refused(id, rule,
  {text: typeof change === 'string' ? change : JSON.stringify({...outer, ...change})});
const outerRecords = [
  accepted('five-fields', {text: outerText}),
  accepted('no-log', {text: JSON.stringify({...outer, unverifiedLogArtifactBase64: null})}),
  outerForm('another-format', 'outer-shape', {format: 'synthetic-outer-evidence-byte-record-v2'}),
  outerForm('sixth-field', 'outer-shape', {extra: null}),
  outerForm('missing-field', 'outer-shape', {unverifiedLogArtifactBase64: undefined}),
  outerForm('jws-is-null', 'outer-base64', {compactJwsBase64: null}),
  outerForm('jws-is-empty', 'outer-base64', {compactJwsBase64: ''}),
  outerForm('jws-with-spare-bits', 'outer-base64', {compactJwsBase64: 'QR=='}),
  outerForm('jws-without-padding', 'outer-base64', {compactJwsBase64: 'QQ'}),
  outerForm('array', 'outer-syntax', `[${outerText}]`),
  outerForm('semicolon', 'outer-syntax', outerText.replace(',', ';')),
  outerForm('comma-at-the-end', 'outer-string', outerText.slice(0, -1) + ',}'),
  outerForm('name-without-quotes', 'outer-string', outerText.replace('"format"', 'format')),
  outerForm('number', 'outer-value', outerText.replace('"QQ=="', '1')),
  outerForm('nested-array', 'outer-value', outerText.replace('"QQ=="', '["QQ=="]')),
  outerForm('second-value', 'outer-trailing', outerText + '{}'),
  outerForm('no-break-space-at-the-end', 'outer-trailing', outerText + '\u00a0'),
];

const u32 = value => {
  const bytes = Buffer.alloc(4);
  bytes.writeUInt32BE(value);
  return bytes;
};
const field = value => Buffer.concat([u32(value.length), value]);
const [snapshot, one, magic] = [Buffer.from(outerText), Buffer.from([1]), Buffer.from('CCS2')];
const record = (...parts) => ({base64: Buffer.concat([magic, ...parts]).toString('base64')});
const laterRecords = [
  accepted('request-and-response', record(field(snapshot), field(one), field(one))),
  accepted('request-only', record(field(snapshot), field(one), u32(0))),
  accepted('snapshot-only', record(field(snapshot), u32(0), u32(0))),
  refused('response-without-request', 'later-request-first', record(field(snapshot), u32(0), field(one))),
  refused('length-field-of-three-bytes', 'later-length-field', record(field(snapshot), field(one), Buffer.alloc(3))),
  refused('field-one-byte-short', 'later-field', record(field(snapshot), field(one), u32(2), one)),
  refused('no-snapshot', 'later-snapshot', record(u32(0), field(one), field(one))),
];

// Inner extension maps: key handle 01 and signed content 02, or signature 01.
const request = '02 41 01 06 41 02';
const map = (id, rule, call, value) => ({...(rule === null ? accepted(id, {call}) :
  refused(id, rule, {call})), hex: hex(value).toString('hex')});
const response = (id, rule, value) => map(id, rule, 'response', `a2 06 41 01 08 ${value}`);
const zeros = count => '00'.repeat(count);
const cbor = [
  map('request', null, 'request', `a2 ${request}`),
  map('request-with-support', null, 'request', `a3 ${request} 08 f5`),
  map('request-with-byte-after-support', 'support-request', 'request', `a3 ${request} 08 f5 00`),
  map('request-with-key-nine', 'support-request', 'request', `a3 ${request} 09 f5`),
  map('request-map-of-one', 'map-size', 'request', `a1 ${request}`),
  map('request-as-an-array', 'map-size', 'request', `82 ${request}`),
  map('request-ends-after-58', 'byte-string-length', 'request', 'a2 02 41 01 06 58'),
  map('request-ends-inside-59', 'byte-string-length', 'request', 'a2 02 41 01 06 59 01'),
  map('request-content-short', 'byte-string-content', 'request', 'a2 02 41 01 06 42 02'),
  map('request-content-is-text', 'byte-string-type', 'request', 'a2 02 41 01 06 61 02'),
  map('framing-with-args-and-support', null, 'framing', `a4 ${request} 07 40 08 f5`),
  map('framing-map-of-four-without-args', 'framing-end', 'framing', `a4 ${request} 08 f5`),
  map('framing-with-byte-after-support', 'framing-end', 'framing', `a3 ${request} 08 f5 00`),
  map('framing-map-of-one', 'map-size', 'framing', `a1 ${request}`),
  map('framing-map-of-five', 'map-size', 'framing', `a5 ${request} 07 40 08 f5`),
  response('support-of-one-parent', null, '81 81 26'),
  response('support-with-64-parents', null, `81 98 40 ${'26'.repeat(64)}`),
  response('support-with-65-parents', 'support-array', `81 98 41 ${'26'.repeat(65)}`),
  response('support-with-64-items', null, `98 40 82 26 27 f4 ${zeros(62)}`),
  response('support-with-65-items', 'support-array', `98 41 81 26 81 26 f4 ${zeros(62)}`),
  response('support-with-a-third-level', 'support-array', '81 81 81 26'),
  response('support-with-a-map', 'support-type', '81 81 a0'),
  response('support-with-null', 'support-type', '81 81 f6'),
  response('support-is-an-integer', 'support-complete', '01'),
  response('support-ends-in-an-array', 'support-item', '82 81 26'),
  response('support-argument-short', 'support-argument', '81 81 39 01'),
  response('support-argument-reserved', 'support-argument', '81 81 3c'),
  response('support-argument-above-2-to-the-53', 'support-canonical', '81 81 1b 00 20 00 00 00 00 00 00'),
  response('support-algorithm-2-to-the-53-minus-1', 'algorithm-list', '81 81 1b 00 1f ff ff ff ff ff ff'),
  response('support-negative-2-to-the-53', 'support-negative', '81 81 3b 00 1f ff ff ff ff ff ff'),
];

const supportLists = [
  accepted('one-parent', {list: [[-7]]}),
  accepted('range-inside-both-lists', {list: [[-7, -8], [-7, -8], true, 0, -1, 0, -1]}),
  refused('empty', 'support-list', {list: []}),
  refused('object-with-a-length', 'support-list', {list: {0: [-7], length: 1}}),
  refused('no-parents', 'algorithm-list', {list: [[]]}),
  refused('no-children', 'algorithm-list-children', {list: [[-7], []]}),
  refused('parents-in-an-object', 'algorithm-list', {list: [{0: -7, length: 1}]}),
  refused('parent-start-is-an-array', 'parent-index', {list: [[-7], true, [0], 0]}),
  refused('parent-start-negative', 'parent-index', {list: [[-7], true, -1, 0]}),
  refused('child-start-negative', 'child-index', {list: [[-7, -8], true, 0, -1, -1]}),
  refused('child-start-with-a-fraction', 'child-index', {list: [[-7], true, 0, 0.5]}),
  refused('child-range-too-long', 'matrix-range', {list: [[-7], [-8], true, 0, 0, -1]}),
];

const attestationFormats = [
  accepted('packed', {format: 'packed'}),
  refused('empty', 'attestation-format', {format: ''}),
  refused('number', 'attestation-format', {format: 5}),
];

const labels = count => Array.from({length: count}, (_, i) => -1 - i);
const finding = (id, rule, value) => refused(id, rule, {finding: value});
const label = (id, rule, value) => ({...(rule === null ? accepted(id, {}) : refused(id, rule, {})),
  finding: {kind: 'map', alg: -7, additionalParameterLabels: value}, applicable: value});
const conditionalArgs = [
  accepted('map', {finding: {kind: 'map', alg: -7}}),
  accepted('omitted', {finding: {kind: 'omitted'}}),
  finding('null', 'decoder-finding', null),
  finding('string', 'decoder-finding', 'map'),
  finding('omitted-with-alg', 'finding-without-alg', {kind: 'omitted', alg: -7}),
  finding('invalid-with-alg', 'finding-without-alg', {kind: 'invalid', alg: -7}),
  finding('another-kind', 'finding-kind', {kind: 'other', alg: -7}),
  label('64-labels', null, labels(64)),
  label('65-labels', 'labels', labels(65)),
  label('labels-zero-two-and-four', null, [0, 2, 4]),
  label('label-three', 'labels', [3]),
  label('label-with-a-fraction', 'labels', [1.5]),
  label('labels-in-an-object', 'labels', {0: -1, length: 1}),
  refused('parameter-policy-null', 'parameter-policy', {
    finding: {kind: 'map', alg: -7, additionalParameterLabels: []}, parameterPolicy: null}),
];

// Changed fields of operation-evidence.json, or of a policy that requires all four facts.
const {cosePublicKeyHex} = operation.keyGeneration;
const change = (id, rule, path, value) => refused(id, rule, {path, value});
const operations = [
  accepted('unchanged', {}),
  change('another-algorithm', 'operation-algorithm', ['keyGeneration', 'signingAlgorithm'], 'ES256'),
  change('cose-key-with-another-kty', 'cose-key', ['keyGeneration', 'cosePublicKeyHex'],
    cosePublicKeyHex.replace('a401', 'a402')),
  change('cose-key-in-an-array', 'cose-key', ['keyGeneration', 'cosePublicKeyHex'], [...cosePublicKeyHex]),
  change('tbs-in-an-array', 'octet-hex', ['signingOperation', 'tbsHex'], ['00']),
  refused('policy-null', 'verifier-policy', {policy: null}),
  refused('policy-value-is-a-string', 'policy-boolean', {policyChange: {requireUserPresence: 'yes'}}),
  refused('policy-value-is-zero', 'policy-boolean', {policyChange: {requireUserPresence: 0}}),
];
const raw = cosePublicKeyHex.slice(-64);
const spkiKeys = [
  accepted('ed25519', {hex: '302a300506032b6570032100' + raw}),
  refused('x25519-identifier', 'ed25519-spki', {hex: '302a300506032b656e032100' + raw}),
];

// Timestamp tokens with a changed tag or an unsigned attribute, all with a valid signature.
let serial = 0xa1;
const operationBytes = readFileSync(new URL('../vectors/operation-evidence.json', import.meta.url));
const token = form => ({covered: 'operation',
  ...issue(operationBytes, '20261201000000Z', (serial++).toString(16), undefined, form)});
const signingTime = signedAttribute('2a864886f70d010905', der('170d3236313230313030303030305a'));
const tagged = (bytes, tag) => Buffer.concat([Buffer.from([tag]), bytes.subarray(1)]);
const digestType = oid('2a864886f70d010904');
const tokenCase = (id, rule, attributes) =>
  ({...refused(id, rule, {ninthSnapshot: 'accepted'}), token: token({attributes})});
// The first octet of a token is outside its signature.
function withFirstOctet(tag) {
  const {tokenDerBase64, tokenDerSha256, ...rest} = token({});
  const bytes = tagged(base64(tokenDerBase64), tag);
  return {...rest, tokenDerSha256: digest('sha256', bytes), tokenDerBase64: bytes.toString('base64')};
}
const ruleOf = tag => (tag & 0x1f) === 0x1f ? 'token-tag-form' : 'token-attribute-tag';
const tokens = [
  {...accepted('another-attribute', {}), token: token({attributes: list => [...list, signingTime]})},
  refused('content-info-with-tag-31', 'token-content-info-tag',
    {ninthSnapshot: 'accepted', token: withFirstOctet(0x31)}),
  refused('content-info-with-tag-3f', 'token-tag-form',
    {ninthSnapshot: 'accepted', token: withFirstOctet(0x3f)}),
  refused('unsigned-attribute', 'token-unsigned-attributes',
    {token: token({unsignedAttributes:
      'a1' + signingTime.length.toString(16) + signingTime.toString('hex')})}),
  ...[0x31, 0x3f].map(tag => tokenCase(`message-digest-with-tag-${tag.toString(16)}`, ruleOf(tag),
    list => list.map(item => item.includes(digestType) ? tagged(item, tag) : item))),
  ...[0x04, 0x1f, 0x31, 0x3f, 0xbf].map(tag => tokenCase(
    `another-attribute-with-tag-${tag.toString(16).padStart(2, '0')}`, ruleOf(tag),
    list => [...list, tagged(signingTime, tag)])),
];

const signedNote = 'C2SP signed-note, Format';
const signedNoteBase64 = 'C2SP signed-note, Conventions used in this document';
const checkpointText = 'C2SP tlog-checkpoint, Note text';
const component = 'this component';
const cddl = 'pinned v6 CDDL, input and output maps';
const rules = {
  'signature-count': `${component}; C2SP signed-note, Format, requires at least 16`,
  'origin-length': 'C2SP tlog-cosignature, CosignedSubtree log_origin<1..2^8-1>',
  'control-character': signedNote, 'note-end': signedNote, 'signature-line': signedNote,
  'signature-key-id': signedNote, 'signature-base64': signedNoteBase64,
  'trusted-signature': 'C2SP signed-note, Signatures',
  'size-decimal': 'C2SP tlog-checkpoint, Conventions used in this document',
  'size-range': component, 'text-lines': checkpointText,
  'root-base64': 'C2SP tlog-checkpoint, Conventions used in this document',
  'root-length': checkpointText,
  'token-attribute-tag': 'RFC 5652, section 5.3', 'token-content-info-tag': 'RFC 5652, section 3',
  'later-snapshot': component, 'support-type': cddl, 'support-request': cddl,
};
const groups = {checkpointNotes, logInputs, entries, proofArtifacts, outerRecords, laterRecords, cbor,
  supportLists, attestationFormats, conditionalArgs, operations, spkiKeys, tokens};
for (const item of Object.values(groups).flat())
  if (item.rule) rules[item.rule] ??= component;

const vector = {
  scope: 'Synthetic inputs with a wrong form for the reference modules, with accepted inputs next to the limits. Each refused input names the rule that refuses it. The rule names belong to this vector; the modules define no result codes. ninthSnapshot is the result in the ninth public snapshot, where it was another one. The checkpoint signatures use a published seed label, so the private key is public. A test signer issued the timestamp tokens and chose their genTime; no TSA took part.',
  sources: checkpoint.sources,
  privateKeysPublic: true,
  mlDsa87SeedLabel: checkpoint.mlDsa87SeedLabel,
  rules: Object.fromEntries(Object.entries(rules).sort(([a], [b]) => a < b ? -1 : 1)),
  signatureLines,
  tokenTrustAnchorDerBase64: tokenRoot.certificate.toString('base64'),
  tokenCovered: {operation: {source: 'the exact bytes of operation-evidence.json',
    sha512: digest('sha512', operationBytes)}},
  ...groups,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/input-form-rejections.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
