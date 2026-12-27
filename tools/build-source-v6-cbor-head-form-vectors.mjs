// Builds vectors/source-v6-cbor-head-forms.json: the maps of the pinned v6 sign extension with
// longer heads. A head is the first part of a CBOR item, which holds its type and its size or
// value (RFC 8949 section 3). Each refused case has the same content as an accepted one whose
// heads are the shortest. The bytes are written here by hand and no reader is called. The key
// handle, the content and the signature are short placeholders, so there is no key and no
// valid signature. An optional argument names another output file.
import {writeFileSync} from 'node:fs';

const handle = 'a1b2c3d4', content = '616263', signature = 'e5f60718';
const two = '0244' + handle, six = '0643' + content, sig = '0644' + signature;
const args = '0741a0', support = '08f5', list = '08818126';
const longHandle = '01'.repeat(255), shortHandle = '01'.repeat(23), longSignature = '02'.repeat(64);
const cases = [];
const read = (id, call, hex) => cases.push({id, call, hex, expected: 'read'});
const refused = (id, shortest, hex, expected) => cases.push({id,
  call: cases.find(item => item.id === shortest).call, shortest, hex, expected});

read('request', 'request', 'a2' + two + six);
read('request-with-support', 'request', 'a3' + two + six + support);
read('request-with-a-key-handle-of-23-bytes', 'request', 'a20257' + shortHandle + six);
read('request-with-a-key-handle-of-255-bytes', 'request', 'a20258ff' + longHandle + six);
read('framing', 'framing', 'a2' + two + six);
read('framing-with-args-and-support', 'framing', 'a4' + two + six + args + support);
read('response', 'response', 'a1' + sig);
read('response-with-a-signature-of-64-bytes', 'response', 'a1065840' + longSignature);
read('response-with-support', 'response', 'a2' + sig + list);

// A head whose size or value is in the bytes after the first one. The additional information
// is 24 for one byte, 25 for two, 26 for four and 27 for eight.
const widths = [['one-byte', 1, 24], ['two-bytes', 2, 25], ['four-bytes', 4, 26], ['eight-bytes', 8, 27]];
const head = (major, value, [, size, additional]) =>
  ((major << 5) + additional).toString(16).padStart(2, '0') + value.toString(16).padStart(2 * size, '0');

const type = 'byte-string-type';
refused('key-handle-in-two-chunks', 'request', 'a2025f42a1b242c3d4ff' + six, type);
refused('key-handle-in-one-chunk', 'request', 'a2025f44' + handle + 'ff' + six, type);
refused('content-in-two-chunks', 'request', 'a2' + two + '065f4161426263ff', type);
refused('signature-in-two-chunks', 'response', 'a1065f42e5f6420718ff', type);
refused('signature-in-one-chunk', 'response', 'a1065f44' + signature + 'ff', type);
refused('framing-key-handle-in-two-chunks', 'framing', 'a2025f42a1b242c3d4ff' + six, type);
refused('framing-args-in-one-chunk', 'framing-with-args-and-support',
  'a4' + two + six + '075f41a0ff' + support, type);

for (const [name, size, body, all] of [['request', 2, two + six, true],
  ['request-with-support', 3, two + six + support, false], ['framing', 2, two + six, false],
  ['framing-with-args-and-support', 4, two + six + args + support, true],
  ['response', 1, sig, true], ['response-with-support', 2, sig + list, false]]) {
  for (const width of all ? widths : widths.slice(0, 1))
    refused(`${name}-map-size-in-${width[0]}`, name, head(5, size, width) + body, 'map-size');
  refused(`${name}-map-of-unlimited-length`, name, 'bf' + body + 'ff', 'map-size');
}

for (const width of widths) {
  refused(`key-2-in-${width[0]}`, 'request', 'a2' + head(0, 2, width) + two.slice(2) + six, 'map-key');
  refused(`key-6-of-the-content-in-${width[0]}`, 'request',
    'a2' + two + head(0, 6, width) + six.slice(2), 'map-key');
  refused(`key-6-of-the-signature-in-${width[0]}`, 'response',
    'a1' + head(0, 6, width) + sig.slice(2), 'map-key');
}
const [oneByte] = widths, full = 'framing-with-args-and-support';
refused('framing-key-2-in-one-byte', 'framing',
  'a2' + head(0, 2, oneByte) + two.slice(2) + six, 'map-key');
refused('framing-key-6-in-one-byte', 'framing',
  'a2' + two + head(0, 6, oneByte) + six.slice(2), 'map-key');
refused('framing-key-7-in-one-byte', full,
  'a4' + two + six + head(0, 7, oneByte) + args.slice(2) + support, 'support-request');
refused('framing-key-8-in-one-byte', full,
  'a4' + two + six + args + head(0, 8, oneByte) + 'f5', 'support-request');
refused('request-key-8-in-one-byte', 'request-with-support',
  'a3' + two + six + head(0, 8, oneByte) + 'f5', 'support-request');
refused('response-key-8-in-one-byte', 'response-with-support',
  'a2' + sig + head(0, 8, oneByte) + list.slice(2), 'support-key');

for (const width of widths) {
  const rule = width[1] < 3 ? 'byte-string-shortest' : type;
  refused(`key-handle-length-in-${width[0]}`, 'request',
    'a202' + head(2, 4, width) + handle + six, rule);
  refused(`content-length-in-${width[0]}`, 'request',
    'a2' + two + '06' + head(2, 3, width) + content, rule);
  refused(`signature-length-in-${width[0]}`, 'response',
    'a106' + head(2, 4, width) + signature, rule);
  refused(`framing-args-length-in-${width[0]}`, full,
    'a4' + two + six + '07' + head(2, 1, width) + 'a0' + support, rule);
}
const shortest = 'byte-string-shortest', twoBytes = widths[1];
refused('framing-key-handle-length-in-one-byte', 'framing',
  'a202' + head(2, 4, oneByte) + handle + six, shortest);
refused('key-handle-of-23-bytes-length-in-one-byte', 'request-with-a-key-handle-of-23-bytes',
  'a202' + head(2, 23, oneByte) + shortHandle + six, shortest);
refused('key-handle-of-255-bytes-length-in-two-bytes', 'request-with-a-key-handle-of-255-bytes',
  'a202' + head(2, 255, twoBytes) + longHandle + six, shortest);
refused('signature-of-64-bytes-length-in-two-bytes', 'response-with-a-signature-of-64-bytes',
  'a106' + head(2, 64, twoBytes) + longSignature, shortest);

// The algorithm -7 has the value 6 in major type 1.
refused('algorithm-in-one-byte', 'response-with-support',
  'a2' + sig + '088181' + head(1, 6, oneByte), 'support-shortest');
refused('algorithm-in-two-bytes', 'response-with-support',
  'a2' + sig + '088181' + head(1, 6, twoBytes), 'support-shortest');
refused('support-list-size-in-one-byte', 'response-with-support',
  'a2' + sig + '08' + head(4, 1, oneByte) + '8126', 'support-shortest');
refused('support-list-of-unlimited-length', 'response-with-support',
  'a2' + sig + '089f8126ff', 'support-argument');

const vector = {
  scope: 'Synthetic maps of the pinned v6 sign extension with heads that are not the shortest. The key handle, the content and the signature are placeholders; no authenticator, browser or signature is involved.',
  rules: {
    'map-size': 'The map has a size, and its head is one byte.',
    'map-key': 'The key of a member is one byte with the expected value.',
    'support-request': 'After the byte strings, a request has nothing or the key 8 in one byte and true.',
    'support-key': 'The second member of a response has the key 8 in one byte.',
    'byte-string-type': 'A byte string has a length, in the first byte or in one or two bytes after it.',
    'byte-string-shortest': 'The length of a byte string is in the shortest head.',
    'support-shortest': 'A number or the size of an array in a support list is in the shortest head.',
    'support-argument': 'An array in a support list has a size.',
  },
  cases,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/source-v6-cbor-head-forms.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n');
