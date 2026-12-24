// Builds vectors/timestamp-token-form.json: ML-DSA-87 RFC 3161 tokens whose signed
// parts have an unusual or a wrong form, two renewals at the end of the RSA TSA
// certificate, and one token over a checkpoint with a changed signature line. The keys
// exist only in memory, so a rebuild yields a new test root and new, equally valid
// tokens. An optional argument names another output file.
import {readFileSync, writeFileSync} from 'node:fs';
import {digest, issue, newRoot, octets, oid, root, signedAttribute} from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const load = name => JSON.parse(read(name));
const base64 = value => Buffer.from(value, 'base64');

const policy = load('log-test-policy.json');
const note = base64(load('log-proof.json').proof.checkpointNoteBase64).toString('utf8');
const start = note.lastIndexOf(' ') + 1;
const line = base64(note.slice(start, -1));
line[line.length - 1] ^= 1;
const changedNote = Buffer.from(note.slice(0, start) + line.toString('base64') + '\n', 'utf8');
const covered = {
  operation: ['the exact bytes of operation-evidence.json', read('operation-evidence.json')],
  renewalRecord: ['covered.snapshotAndRoot of first-token-renewal.json',
    base64(load('first-token-renewal.json').covered.snapshotAndRoot.bytesBase64)],
  changedSignatureLine: ['log key, previous checkpoint, and the current checkpoint with one changed signature bit',
    Buffer.from(JSON.stringify({format: 'synthetic-log-checkpoint-record-v1',
      publicKeyRawHex: policy.publicKeyRawHex, checkpointNotesBase64:
        [policy.previousCheckpointBase64, changedNote.toString('base64')]}), 'utf8')],
};

let serial = 0x71;
const oneSecond = '3003020101';
const token = (genTime, {accuracy = oneSecond, target = 'operation', ...form} = {}) => ({covered: target,
  ...issue(covered[target][1], genTime, (serial++).toString(16), accuracy, form)});
const time = '20261201000000Z';
const refused = (id, error, genTime = time, more) => ({id, error, token: token(genTime, more)});
const CONTENT_TYPE = '2a864886f70d010903';
const MESSAGE_DIGEST = '2a864886f70d010904';
const DATA = oid('2a864886f70d010701');
const more = (...added) => ({attributes: list => [...list, ...added]});

const vector = {
  scope: 'Synthetic ML-DSA-87 RFC 3161 tokens. Each token has a valid signature; the refused ones have a wrong form in their signed parts. A test signer issued them and chose every genTime; no TSA took part. The validity period of the ML-DSA-87 test certificates is not checked. A genTime with a byte outside ASCII is shown with the character of the same number.',
  issuedByTsa: false,
  genTimeIsSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  trustAnchorDerBase64: root.certificate.toString('base64'),
  covered: Object.fromEntries(Object.entries(covered).map(([name, [source, bytes]]) =>
    [name, {source, sha512: digest('sha512', bytes),
      ...(name === 'changedSignatureLine' && {bytesBase64: bytes.toString('base64')})}])),
  read: [
    {id: 'february-29-in-a-leap-year', latestTime: '2028-02-29T00:00:01Z', token: token('20280229000000Z')},
    {id: 'midnight-as-the-next-day', latestTime: '2026-12-02T00:00:01Z', token: token('20261202000000Z')},
  ],
  refused: [
    refused('february-29-in-a-common-year', 'genTime', '20260229000000Z'),
    refused('february-30', 'genTime', '20260230000000Z'),
    refused('april-31', 'genTime', '20260431000000Z'),
    refused('month-13', 'genTime', '20261301000000Z'),
    refused('hour-24', 'genTime', '20261201240000Z'),
    refused('second-60', 'genTime', '20261231235960Z'),
    refused('without-seconds', 'genTime', '202612010000Z'),
    refused('without-z', 'genTime', '20261201000000'),
    refused('digit-with-the-high-bit-set', 'genTime', '2026120\u00b1000000Z'),
    refused('seconds-twice', 'accuracy field order', time, {accuracy: '3006020101020101'}),
    refused('milliseconds-twice', 'accuracy field order', time, {accuracy: '3006800101800101'}),
    refused('microseconds-twice', 'accuracy field order', time, {accuracy: '3006810101810101'}),
    refused('unknown-accuracy-field', 'accuracy field order', time, {accuracy: '3003820101'}),
    refused('empty-integer', 'DER minimal integer', time, {accuracy: '30020200'}),
    refused('negative-integer-not-minimal', 'DER minimal integer', time, {accuracy: '30040202ff80'}),
    refused('ordering-field', 'DER structure', time, {accuracy: oneSecond + '0101ff'}),
    refused('bytes-after-the-tst-info', 'DER structure', time,
      {info: info => Buffer.concat([info, Buffer.from('0500', 'hex')])}),
    refused('tst-info-as-a-set', 'DER structure', time,
      {info: info => Buffer.concat([Buffer.from([0x31]), info.subarray(1)])}),
    refused('content-type-attribute-is-data', 'content-type attribute', time, {attributes: list =>
      [signedAttribute(CONTENT_TYPE, DATA), ...list.slice(1)]}),
    refused('two-content-types', 'repeated attribute', time, more(signedAttribute(CONTENT_TYPE, DATA))),
    // DER puts the zero value first, so a reader that keeps the last value finds the right one.
    refused('two-message-digests', 'repeated attribute', time,
      more(signedAttribute(MESSAGE_DIGEST, octets(Buffer.alloc(64))))),
    refused('another-attribute-twice', 'repeated attribute', time,
      {attributes: list => [...list, list.at(-1)]}),
  ],
  refusedAnchors: [
    {id: 'same-key-and-name-without-ca', error: 'certificate chain',
      anchorDerBase64: newRoot({key: root.key, ca: false}).certificate.toString('base64')},
    {id: 'same-key-with-another-name', error: 'certificate chain',
      anchorDerBase64: newRoot({key: root.key, subject: 'CertConcord other test root'})
        .certificate.toString('base64')},
  ],
  renewals: {
    beforeCertificateEnd: token('20361124013331Z', {target: 'renewalRecord'}),
    atCertificateEnd: token('20361124013332Z', {target: 'renewalRecord'}),
  },
  changedSignatureLine: token(time, {target: 'changedSignatureLine'}),
};
writeFileSync(process.argv[2] ?? new URL('../vectors/timestamp-token-form.json', import.meta.url),
  JSON.stringify(vector, null, 2).replace('\u00b1', '\\u00b1') + '\n');
