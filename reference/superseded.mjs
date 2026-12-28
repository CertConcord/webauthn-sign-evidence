// Shared by the tests; no reference module imports it.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';

// The cases of earlier vectors whose result a later rule changed
const superseded = JSON.parse(readFileSync(new URL('../superseded.json', import.meta.url))).entries;

// A case with the members in now in place of those in earlier. A member that only earlier has is gone,
// and one that only now has is new. It fails if the case does not have what earlier states.
export function replaced(item, {earlier, now}) {
  const rest = {...item};
  for (const [member, value] of Object.entries(earlier)) {
    assert.deepEqual(Object.hasOwn(rest, member) && {value: rest[member]}, {value}, item.id);
    delete rest[member];
  }
  for (const member of Object.keys(now)) assert(!Object.hasOwn(rest, member), item.id);
  return {...rest, ...now};
}

// The cases of a stored vector by the present rules, where the vector has members of an earlier
// one. It fails if a listed case is absent or has another value in the vector.
export function present(vector, group, cases) {
  const list = superseded.filter(({file, array}) => file === 'vectors/' + vector && array === '/' + group);
  for (const {id} of list) assert.equal(cases.filter(item => item.id === id).length, 1, id);
  return cases.map(item => {
    const entry = list.find(({id}) => id === item.id);
    return entry ? replaced(item, entry) : {...item};
  });
}
