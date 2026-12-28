import assert from 'node:assert/strict';
import {readFileSync, readdirSync} from 'node:fs';
import test from 'node:test';
import {replaced} from './superseded.mjs';

const text = name => readFileSync(new URL('../' + name, import.meta.url), 'utf8');
const index = JSON.parse(text('superseded.json'));
const {entries} = index;
const place = ({file, array, id}) => [file, array, id].join('\n');
const listOf = ({file, array}) => {
  const list = array.split('/').slice(1).reduce((value, name) => value[name], JSON.parse(text(file)));
  assert(Array.isArray(list), file + array);
  return list;
};

test('the index has its format and order', () => {
  assert.deepEqual(Object.keys(index), ['format', 'entries']);
  assert.equal(index.format, 'superseded-index-1');
  assert(entries.length > 0);
  for (const entry of entries) {
    assert.deepEqual(Object.keys(entry), ['file', 'array', 'id', 'earlier', 'now', 'since', 'heldBy']);
    assert(Object.keys(entry.now).length > 0, place(entry));
    for (const [member, value] of Object.entries(entry.now))
      if (Object.hasOwn(entry.earlier, member)) assert.notDeepEqual(entry.earlier[member], value, place(entry));
  }
  assert.deepEqual(entries.map(place), [...new Set(entries.map(place))].sort());
});

test('each entry is one case of its array, with the earlier result', () => {
  for (const entry of entries) {
    const found = listOf(entry).filter(({id}) => id === entry.id);
    assert.equal(found.length, 1, place(entry));
    replaced(found[0], entry);
  }
});

test('an entry can change, remove and add members of a case', () => {
  const item = {id: 'a', expected: 'read', chosen: null, other: 1};
  assert.deepEqual(replaced(item, {earlier: {expected: 'read', chosen: null}, now: {expected: 'refused', rule: 'b'}}),
    {id: 'a', other: 1, expected: 'refused', rule: 'b'});
  assert.deepEqual(item, {id: 'a', expected: 'read', chosen: null, other: 1});
  for (const wrong of [{earlier: {expected: 'refused'}, now: {expected: 'c'}}, {earlier: {rule: undefined}, now: {reason: 'c'}},
    {earlier: {expected: 'read'}, now: {expected: 'c', other: 2}}])
    assert.throws(() => replaced(item, wrong), {name: 'AssertionError'});
});

test('each entry names a section of the changes and a file with a case of the present result', () => {
  const lines = text('CHANGES.md').split('\n');
  for (const {since, heldBy, now} of entries) {
    assert.equal(lines.filter(line => line === '## ' + since).length, 1, since);
    const cases = Object.entries(JSON.parse(text(heldBy))).filter(([name, value]) =>
      Array.isArray(value) && name !== 'superseded').flatMap(([, value]) => value);
    for (const [member, value] of Object.entries(now))
      assert(cases.some(item => item[member] === value), heldBy + ' ' + value);
  }
});

test('the index has the cases that the vectors list, and no others', () => {
  const lists = readdirSync(new URL('../vectors/', import.meta.url)).filter(name => name.endsWith('.json'))
    .flatMap(name => JSON.parse(text('vectors/' + name)).superseded ?? []);
  const listed = lists.map(({vector, group, id, member = 'expected', stated, expected}) =>
    [place({file: 'vectors/' + vector, array: '/' + group, id}), {[member]: stated}, {[member]: expected}]);
  assert.deepEqual(entries.map(entry => [place(entry), entry.earlier, entry.now]),
    listed.sort(([one], [other]) => one < other ? -1 : 1));
});
