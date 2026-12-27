import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {V6_EXTENSION_IDENTIFIER, decodeSyntheticSignResponse} from './source-v6-cbor-boundary.mjs';
import {decodeDraftSupportList} from './source-v6-model.mjs';

const vector = JSON.parse(readFileSync(new URL('../vectors/support-list-length.json', import.meta.url)));

// CBOR for a support list: integers, true and arrays, each in its shortest form.
function cbor(value) {
  if (value === true) return Buffer.of(0xf5);
  const [major, size] = Array.isArray(value) ? [0x80, value.length] : value < 0 ? [0x20, -1 - value] : [0, value];
  const head = size < 24 ? Buffer.of(major | size) : size < 256 ? Buffer.of(major | 24, size) :
    Buffer.of(major | 25, size >> 8, size & 255);
  return Array.isArray(value) ? Buffer.concat([head, ...value.map(cbor)]) : head;
}

test('an array of a support list has at most 64 items, in a direct call and in CBOR', async context => {
  for (const {id, result, list} of vector.supportLists)
    await context.test(id, () => {
      const response = Buffer.concat([Buffer.from('a2064100' + '08', 'hex'), cbor(list)]);
      const decode = () => decodeSyntheticSignResponse(response, V6_EXTENSION_IDENTIFIER);
      if (result === 'accepted') {
        assert(decodeDraftSupportList(list).pairs.length > 0);
        assert.doesNotThrow(decode);
      } else {
        assert.throws(() => decodeDraftSupportList(list),
          {name: 'RangeError', message: /has more items than the 64 that this decoder reads$/});
        assert.throws(decode);
      }
    });
});
