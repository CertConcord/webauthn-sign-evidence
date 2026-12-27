import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {decodeSyntheticSignRequest, decodeSyntheticSignResponse,
  extractSyntheticSignRequestFraming} from './source-v6-cbor-boundary.mjs';

const vector = JSON.parse(readFileSync(
  new URL('../vectors/source-v6-cbor-head-forms.json', import.meta.url), 'utf8'));
const messages = {
  'map-size': 'Unexpected synthetic extension map size',
  'map-key': 'Unexpected synthetic extension map key',
  'support-request': 'Sign support request must be true',
  'support-key': 'Expected support map key',
  'byte-string-type': 'Expected a definite CBOR byte string',
  'byte-string-shortest': 'Noncanonical CBOR byte-string length',
  'support-shortest': 'Noncanonical or unsafe CBOR argument',
  'support-argument': 'Unsupported or truncated CBOR argument',
};
const read = ({call, hex}) => ({
  request: decodeSyntheticSignRequest, framing: extractSyntheticSignRequestFraming,
  response: bytes => decodeSyntheticSignResponse(bytes, 'previewSign5'),
})[call](Buffer.from(hex, 'hex'));

// The member with the shortest heads, for a byte string of at most 255 bytes.
const member = (key, bytes) => Buffer.concat([
  Buffer.from(bytes.length < 24 ? [key, 0x40 + bytes.length] : [key, 0x58, bytes.length]), bytes]);

test('an accepted map is the one with the shortest heads for its content', async context => {
  const accepted = vector.cases.filter(({expected}) => expected === 'read');
  assert.equal(accepted.length, 9);
  for (const item of accepted)
    await context.test(item.id, () => {
      const found = read(item), members = [];
      if (item.call === 'response') {
        members.push(member(6, found.signatureBytes()));
        if (found.supportList() !== null) {
          assert.deepEqual(found.supportList(), [[-7]]);
          members.push(Buffer.from('08818126', 'hex'));
        }
      } else {
        members.push(member(2, found.keyHandleBytes()), member(6, found.toBeSignedBytes()));
        if (found.argsPresent) members.push(member(7, found.argsContentBytes()));
        if (found.supportRequested) members.push(Buffer.from('08f5', 'hex'));
      }
      assert.equal(Buffer.concat([Buffer.from([0xa0 + members.length]), ...members])
        .toString('hex'), item.hex);
    });
});

test('a map with a longer head is refused', async context => {
  assert.deepEqual(Object.keys(messages).sort(), Object.keys(vector.rules).sort());
  for (const item of vector.cases.filter(({expected}) => expected !== 'read'))
    await context.test(item.id, () => {
      const shortest = vector.cases.find(({id}) => id === item.shortest);
      assert.deepEqual([shortest.expected, shortest.call], ['read', item.call]);
      assert(item.hex.length > shortest.hex.length);
      assert.throws(() => read(item), {name: 'TypeError', message: messages[item.expected]});
    });
});
