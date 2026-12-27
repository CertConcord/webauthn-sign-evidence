// Shared by the tests; no reference module imports it.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

// The cases of earlier vectors whose result a later rule changed
const superseded = JSON.parse(readFileSync(new URL('../superseded.json', import.meta.url))).entries;

// The cases of a stored vector with the result of the present rule, where the vector has that of
// an earlier one. It fails if a listed case is absent or has another result in the vector.
export function present(vector, group, cases) {
  const list = superseded.filter(({file, array}) => file === 'vectors/' + vector && array === '/' + group);
  for (const {id, earlier} of list)
    assert.deepEqual(cases.filter(item => item.id === id).map(({expected}) => ({expected})), [earlier], id);
  return cases.map(item => ({...item,
    expected: list.find(({id}) => id === item.id)?.now.expected ?? item.expected}));
}
