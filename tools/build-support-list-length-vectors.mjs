// Builds vectors/support-list-length.json: support lists with 64 and 65 items in each of their
// three arrays. An optional argument names another output file.
import {writeFileSync} from 'node:fs';

const many = count => Array.from({length: count}, (_, at) => -1000 - at);
const ranges = count => Array(count).fill(0);
const item = (id, list) => ({id, ...(id.endsWith('-65') ? {result: 'refused', rule: 'support-list-length'} :
  {result: 'accepted'}), list});
const vector = {
  scope: 'Support lists of the pinned v6 text whose arrays have 64 or 65 items. The text gives no limit; the limit belongs to this component.',
  rules: {'support-list-length': 'This component: each array of a support list has at most 64 items, in CBOR and in a direct call.'},
  supportLists: [
    item('list-of-64', [[-7], true, ...ranges(62)]),
    item('list-of-65', [[-7], [-8], true, ...ranges(62)]),
    item('parents-of-64', [many(64), [-7]]),
    item('parents-of-65', [many(65), [-7]]),
    item('children-of-64', [[-7], many(64)]),
    item('children-of-65', [[-7], many(65)]),
  ],
};
writeFileSync(process.argv[2] ?? new URL('../vectors/support-list-length.json', import.meta.url),
  JSON.stringify(vector) + '\n');
