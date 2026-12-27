// Builds vectors/log-proof-artifact-forms.json: the stored log proof of log-proof.json with one
// value in another form, or with characters around its JSON. No reader is called and nothing
// is signed; one case changes a bit of an existing signature. An optional argument names
// another output file.
import {readFileSync, writeFileSync} from 'node:fs';

const {proofArtifactBase64} = JSON.parse(readFileSync(
  new URL('../vectors/log-proof.json', import.meta.url), 'utf8'));
const stored = JSON.parse(Buffer.from(proofArtifactBase64, 'base64').toString('utf8'));
const {checkpointNoteBase64: note, entryBundleBase64: bundle, levelZeroTileBase64: tile} = stored;
const cases = [];
const add = (id, expected, change) => cases.push({id, ...change, expected});
// The place gets the JSON text of a value.
const at = (member, value) => ({at: [member].flat(), value: JSON.stringify(value)});
const noteAt = value => at('checkpointNoteBase64', value);
const bundleAt = value => at('entryBundleBase64', value);
const tileAt = value => at('levelZeroTileBase64', value);

add('unchanged', 'verified', {});

// The base64 of the note has no plus sign and no slash, so four letters replace it.
add('note-with-a-plus-sign', 'note-end', noteAt('fn5+'));
add('note-with-a-minus-sign', 'artifact-base64', noteAt('fn5-'));
add('note-with-a-slash', 'note-end', noteAt('Pz8/'));
add('note-with-an-underscore', 'artifact-base64', noteAt('Pz8_'));
add('bundle-with-a-minus-sign', 'artifact-base64', bundleAt(bundle.replaceAll('+', '-')));
add('bundle-with-an-underscore', 'artifact-base64', bundleAt(bundle.replaceAll('/', '_')));
add('tile-with-minus-signs', 'artifact-base64', tileAt(tile.replaceAll('+', '-')));
add('tile-with-an-underscore', 'artifact-base64', tileAt(tile.replaceAll('/', '_')));

const lines = (text, end) => text.match(/.{1,64}/g).join(end);
for (const [name, place, text] of [['note', noteAt, note], ['bundle', bundleAt, bundle],
  ['tile', tileAt, tile]]) {
  add(`${name}-in-lines-of-64`, 'artifact-base64', place(lines(text, '\n')));
  add(`${name}-before-a-line-feed`, 'artifact-base64', place(text + '\n'));
}
add('tile-in-lines-with-carriage-returns', 'artifact-base64', tileAt(lines(tile, '\r\n')));

for (const name of ['inclusion', 'consistency'])
  add(`${name}-node-after-0x`, 'artifact-path',
    at([`${name}PathHex`, 0], '0x' + stored[`${name}PathHex`][0]));

for (const [name, text] of [['a-space', ' '], ['a-tab', '\t'], ['a-line-feed', '\n'],
  ['a-carriage-return-and-a-line-feed', '\r\n']]) {
  add(`after-${name}`, 'artifact-form', {before: text});
  add(`before-${name}`, 'artifact-form', {after: text});
}
add('before-two-line-feeds', 'artifact-form', {after: '\n\n'});

const escaped = ({at: place, value}) => ({at: place, value: value.replaceAll('/', '\\/')});
add('bundle-with-an-escaped-slash', 'artifact-form', escaped(bundleAt(bundle)));
add('tile-with-an-escaped-slash', 'artifact-form', escaped(tileAt(tile)));

add('index-2-to-the-53-minus-1', 'entry-index', {at: ['entryIndex'], value: String(2n ** 53n - 1n)});
add('index-2-to-the-53', 'artifact-form', {at: ['entryIndex'], value: String(2n ** 53n)});

// These have the right form, and the verification refuses them.
const flipped = (text, index) => {
  const value = Buffer.from(text, 'base64');
  value[index < 0 ? value.length + index : index] ^= 1;
  return value.toString('base64');
};
const otherDigit = text => (text[0] === '0' ? '1' : '0') + text.slice(1);
add('index-of-another-entry', 'entry', at('entryIndex', 3));
add('index-equal-to-the-tree-size', 'entry-index', at('entryIndex', 5));
add('last-bit-of-the-tile-changed', 'tile', tileAt(flipped(tile, -1)));
add('last-bit-of-the-bundle-changed', 'tile', bundleAt(flipped(bundle, -1)));
for (const name of ['inclusion', 'consistency'])
  add(`${name}-node-changed`, `${name}-path`,
    at([`${name}PathHex`, 0], otherDigit(stored[`${name}PathHex`][0])));
const text = Buffer.from(note, 'base64').toString('utf8');
const start = text.lastIndexOf(' ') + 1;
add('last-bit-of-the-signature-changed', 'invalid-signature', noteAt(Buffer.from(
  text.slice(0, start) + flipped(text.slice(start, -1), -1) + '\n', 'utf8').toString('base64')));

const vector = {
  scope: 'Copies of the synthetic log proof of log-proof.json with a changed form or value. The log is a test fixture, and nothing is signed for this vector.',
  proofVector: 'log-proof.json',
  rules: {
    'artifact-form': 'The artifact is the JSON that JSON.stringify writes for its value, and the entry index is an integer from 0 to 2^53 - 1.',
    'artifact-base64': 'The note, the bundle and the tile are canonical base64 in the standard alphabet.',
    'artifact-path': 'A path node is a string of 64 of the digits 0 to 9 and a to f and nothing else.',
    'note-end': 'A checkpoint note has an empty line before its signatures and ends with a line feed.',
    'invalid-signature': 'The signature of the trusted log key is valid over the note text.',
    'entry-index': 'The entry index is less than the tree size.',
    entry: 'The entry of the bundle at the index is that of the JWS.',
    tile: 'The tile holds the leaf hashes of the bundle.',
    'inclusion-path': 'The inclusion path leads from the entry to the root of the checkpoint.',
    'consistency-path': 'The consistency path connects the previous checkpoint and the checkpoint.',
  },
  cases,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/log-proof-artifact-forms.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n');
