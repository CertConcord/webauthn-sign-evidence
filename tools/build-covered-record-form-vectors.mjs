// Builds vectors/covered-record-form.json: JSON records that ML-DSA-87 RFC 3161 tokens cover,
// some with a repeated member name or another form that JSON parsers read in different ways.
// The keys exist only in memory, so a rebuild yields a new test root and new, equally valid
// tokens. An optional argument names another output file.
import {readFileSync, writeFileSync} from 'node:fs';
import {digest, issue, root} from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const load = name => JSON.parse(read(name));
const text = value => Buffer.from(value, 'utf8');
const covered = (file, name) => Buffer.from(load(file).covered[name].bytesBase64, 'base64')
  .toString('utf8');
function edit(source, from, to) {
  if (source.split(from).length !== 2) throw new Error('Not exactly one place for the edit');
  return source.replace(from, () => to);
}

const operation = read('operation-evidence.json').toString('utf8');
const {keyGeneration, signingOperation} = JSON.parse(operation);
const {signatureHex: signature} = signingOperation;
const otherSignature = load('optional-jws.json').signatureHex;
const member = (name, value) => `${JSON.stringify(name)}: ${JSON.stringify(value)}`;
const signed = member('signatureHex', signature);
const inOperation = (from, to) => text(edit(operation, from, to));
const inSignature = to => inOperation(signed, to);
const other = member('signatureHex', otherSignature);
const escaped = value => value.replace('signatureHex', 'signature\\u0048ex');
// Adds members, and possibly bytes that are no UTF-8, before the first member.
const extra = (...parts) => Buffer.concat([text('{'), ...parts.map(part =>
  Buffer.isBuffer(part) ? part : text(part)), text(','), text(operation.trimStart().slice(1))]);
const reversed = value => value === null || typeof value !== 'object' ? value :
  Object.fromEntries(Object.entries(value).reverse().map(([name, item]) => [name, reversed(item)]));

const renewal = covered('first-token-renewal.json', 'snapshotRootAndJwsKey');
const renewed = JSON.parse(renewal);
const rootBase64 = renewed.timestampRootCertificateDerBase64;
const inRoot = value => text(edit(renewal, JSON.stringify(rootBase64), JSON.stringify(value)));
const repeated = (source, name, value, wrong) => {
  const pair = `${JSON.stringify(name)}:${JSON.stringify(value)}`;
  return text(edit(source, pair, `${JSON.stringify(name)}:${JSON.stringify(wrong)},${pair}`));
};
const notes = covered('log-checkpoint-coverage.json', 'bothCheckpoints');
const noted = JSON.parse(notes);
const [firstNote] = noted.checkpointNotesBase64;

let serial = 0x100;
const item = (id, bytes, rule) => ({id, expected: rule ? 'covers-nothing' : 'covers',
  ...(rule && {rule}), recordBase64: bytes.toString('base64'),
  token: issue(bytes, '20261201000000Z', (serial++).toString(16).padStart(4, '0'))});
const NAME = 'record-repeated-name';

const vector = {
  scope: 'Synthetic JSON records, each covered by an ML-DSA-87 RFC 3161 token with a valid signature and a time before every deadline, so that only the form of the record decides. A test signer issued the tokens and chose every genTime; no TSA took part. The rules on the form belong to this component.',
  issuedByTsa: false,
  genTimeIsSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  trustAnchorDerBase64: root.certificate.toString('base64'),
  rules: {
    'record-utf-8': 'The record is valid UTF-8.',
    'record-bom': 'The record does not start with U+FEFF.',
    'record-json': 'The record is one JSON text with nothing after it but whitespace.',
    'record-object': 'The JSON text is an object.',
    'record-repeated-name': 'No object in the record has two members of the same name after escapes.',
    'record-hex': 'A hex value that the caller uses has pairs of lowercase digits and nothing else.',
    'record-base64': 'A base64 value that the caller uses is in its only canonical form.',
    'record-array': 'The notes of a checkpoint record are an array.',
    'record-format': 'The format member of a renewal or checkpoint record has the name of that format.',
  },
  operation: [
    item('members-in-another-order', text(JSON.stringify(reversed(JSON.parse(operation))))),
    item('escaped-name', inSignature(escaped(signed))),
    item('same-name-in-two-objects', extra('"first":{"signatureHex":"00"},"second":{"signatureHex":"00"}')),
    item('member-text-inside-a-string', extra(member('note', `"signatureHex":"${otherSignature}"`))),
    item('same-text-in-two-values', extra('"first":"tbsHex","second":"tbsHex"')),
    item('names-that-differ-in-case', inSignature(`${signed}, ${other.replace('signatureHex', 'signaturehex')}`)),
    item('listed-signature-last', inSignature(`${other}, ${signed}`), NAME),
    item('listed-signature-first', inSignature(`${signed}, ${other}`), NAME),
    item('escaped-name-repeated', inSignature(`${signed}, ${escaped(other)}`), NAME),
    item('same-value-twice', inSignature(`${signed}, ${signed}`), NAME),
    item('public-key-repeated', inOperation(member('cosePublicKeyHex', keyGeneration.cosePublicKeyHex),
      `${member('cosePublicKeyHex', '00')}, ${member('cosePublicKeyHex', keyGeneration.cosePublicKeyHex)}`), NAME),
    item('signed-content-repeated', inOperation(member('tbsHex', signingOperation.tbsHex),
      `${member('tbsHex', '00')}, ${member('tbsHex', signingOperation.tbsHex)}`), NAME),
    item('object-repeated', extra(member('signingOperation', {signatureHex: otherSignature})), NAME),
    item('repeated-in-an-unused-object', extra('"unused":[{"a":1,"a":2}]'), NAME),
    item('invalid-utf-8', extra('"unused":"', Buffer.from('ff', 'hex'), '"'), 'record-utf-8'),
    item('surrogate-as-utf-8', extra('"unused":"', Buffer.from('eda080', 'hex'), '"'), 'record-utf-8'),
    item('byte-order-mark', text('\ufeff' + operation), 'record-bom'),
    item('two-objects', text(operation + operation), 'record-json'),
    item('zero-byte-after-the-object', text(operation + '\0'), 'record-json'),
    item('nan-in-an-unused-member', extra('"unused":NaN'), 'record-json'),
    item('array-around-the-record', text(`[${operation}]`), 'record-object'),
    item('uppercase-signature', inSignature(member('signatureHex', signature.toUpperCase())), 'record-hex'),
    item('odd-number-of-digits', inSignature(member('signatureHex', signature + '0')), 'record-hex'),
    item('characters-after-the-signature', inSignature(member('signatureHex', signature + 'zz')), 'record-hex'),
  ],
  renewal: [
    item('renewal-from-the-text', text(JSON.stringify(reversed(renewed), null, 2))),
    item('snapshot-repeated', repeated(renewal, 'outerSnapshotBase64', renewed.outerSnapshotBase64, 'AAAA'), NAME),
    item('root-repeated', repeated(renewal, 'timestampRootCertificateDerBase64', rootBase64, 'AAAA'), NAME),
    item('jws-key-repeated', repeated(renewal, 'jwsPublicKeySpkiDerBase64',
      renewed.jwsPublicKeySpkiDerBase64, 'AAAA'), NAME),
    item('line-break-in-base64', inRoot(`${rootBase64.slice(0, 64)}\n${rootBase64.slice(64)}`), 'record-base64'),
    item('padding-missing', inRoot(rootBase64.replace(/=+$/, '')), 'record-base64'),
    item('url-safe-alphabet', inRoot(rootBase64.replaceAll('+', '-').replaceAll('/', '_')), 'record-base64'),
    item('trailing-bits-set', inRoot(edit(rootBase64, /5Ks=$/, '5Kt=')), 'record-base64'),
    item('jws-key-null', text(edit(renewal, JSON.stringify(renewed.jwsPublicKeySpkiDerBase64), 'null')), 'record-base64'),
    item('renewal-with-another-format', text(edit(renewal, 'renewal-record-v1', 'renewal-record-v2')), 'record-format'),
  ],
  checkpoints: [
    item('checkpoints-from-the-text', text(JSON.stringify({checkpointNotesBase64: noted.checkpointNotesBase64,
      publicKeyRawHex: noted.publicKeyRawHex, format: noted.format}, null, 2))),
    item('notes-repeated', repeated(notes, 'checkpointNotesBase64', noted.checkpointNotesBase64, []), NAME),
    item('log-key-repeated', repeated(notes, 'publicKeyRawHex', noted.publicKeyRawHex, '00'), NAME),
    item('space-in-a-note', text(edit(notes, firstNote, `${firstNote.slice(0, 64)} ${firstNote.slice(64)}`)), 'record-base64'),
    item('one-note-without-an-array', text(edit(notes, JSON.stringify(noted.checkpointNotesBase64), JSON.stringify(firstNote))), 'record-array'),
    item('uppercase-log-key', text(edit(notes, noted.publicKeyRawHex, noted.publicKeyRawHex.toUpperCase())), 'record-hex'),
    item('checkpoints-with-another-format', text(edit(notes, 'checkpoint-record-v1', 'checkpoint-record-v2')), 'record-format'),
  ],
};
for (const {id, recordBase64, token} of [...vector.operation, ...vector.renewal, ...vector.checkpoints])
  if (digest('sha256', Buffer.from(token.tokenDerBase64, 'base64')) !== token.tokenDerSha256 ||
      recordBase64.length === 0) throw new Error(id);
writeFileSync(process.argv[2] ?? new URL('../vectors/covered-record-form.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n');
