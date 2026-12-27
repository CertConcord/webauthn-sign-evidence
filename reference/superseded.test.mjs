import assert from 'node:assert/strict';
import {readFileSync, readdirSync} from 'node:fs';
import test from 'node:test';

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
    assert.deepEqual(Object.keys(entry.earlier), Object.keys(entry.now));
    for (const member of Object.keys(entry.earlier))
      assert.notDeepEqual(entry.earlier[member], entry.now[member], place(entry));
  }
  assert.deepEqual(entries.map(place), [...new Set(entries.map(place))].sort());
});

test('each entry is one case of its array, with the earlier result', () => {
  for (const entry of entries) {
    const found = listOf(entry).filter(({id}) => id === entry.id);
    assert.equal(found.length, 1, place(entry));
    for (const [member, value] of Object.entries(entry.earlier)) {
      assert(Object.hasOwn(found[0], member), place(entry));
      assert.deepEqual(found[0][member], value, place(entry));
    }
  }
});

test('each entry names a section of the changes and a file with a case of the present result', () => {
  const lines = text('CHANGES.md').split('\n');
  for (const {since, heldBy, now} of entries) {
    assert.equal(lines.filter(line => line === '## ' + since).length, 1, since);
    const cases = Object.entries(JSON.parse(text(heldBy))).filter(([name, value]) =>
      Array.isArray(value) && name !== 'superseded').flatMap(([, value]) => value);
    assert(cases.some(({expected}) => expected === now.expected), heldBy + ' ' + now.expected);
  }
});

test('the index has the cases that the vectors list, and no others', () => {
  const lists = readdirSync(new URL('../vectors/', import.meta.url)).filter(name => name.endsWith('.json'))
    .flatMap(name => JSON.parse(text('vectors/' + name)).superseded ?? []);
  const listed = lists.map(({vector, group, id, stated, expected}) =>
    [place({file: 'vectors/' + vector, array: '/' + group, id}), stated, expected]);
  assert.deepEqual(entries.map(entry => [place(entry), entry.earlier.expected, entry.now.expected]),
    listed.sort(([one], [other]) => one < other ? -1 : 1));
});
