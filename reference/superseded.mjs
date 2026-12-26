// Shared by the tests; no reference module imports it.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

// The vectors of the rules that changed a result of an earlier vector
const superseded = ['timestamp-certificate-critical-extension.json', 'timestamp-signed-attributes.json',
  'timestamp-certificate-key-usage.json', 'timestamp-token-versions.json',
  'timestamp-key-usage-encoding.json'].flatMap(name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url))).superseded);

// The cases of a stored vector with the result of the present rule, where the vector has that of
// an earlier one. It fails if a listed case is absent or has another result in the vector.
export function present(vector, group, cases) {
  const list = superseded.filter(item => item.vector === vector && item.group === group);
  for (const {id, stated} of list)
    assert.deepEqual(cases.filter(item => item.id === id).map(({expected}) => expected), [stated], id);
  return cases.map(item => ({...item,
    expected: list.find(({id}) => id === item.id)?.expected ?? item.expected}));
}
