// Shared by the test and the builder of the combinations; no reference module imports it.
import {readFileSync} from 'node:fs';
import {chainInput, revocationInput} from './token-chain.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const base64 = value => Buffer.from(value, 'base64');
const verified = load('jws-verification.json');
const covered = Object.fromEntries(Object.entries(load('first-token-renewal.json').covered)
  .map(([name, {bytesBase64}]) => [name, base64(bytesBase64)]));

// The outer snapshot and the public key that the caller holds in every combination.
export const holder = {snapshot: base64(verified.snapshotsBase64.original),
  jwsKey: Buffer.from(verified.keysSpkiDerHex.original, 'hex')};

// The values without repeats, in the order of their first use. An absent value is one too.
const distinct = values => [...new Map(values.map(value => [JSON.stringify(value), value])).values()];

// The names of the records in the evidence of a vector.
export const recordsOf = file => distinct(load(file).cases.flatMap(({evidence}) => evidence?.record ?? []));

// The chains, pairs of root and trust anchors, validation times and lists of facts of a vector:
// its parts, or those of its cases.
function partsOf({parts, cases}) {
  if (parts) return {...parts, facts: parts.facts.map(({revocations}) => revocations)};
  const used = cases.filter(({evidence}) => evidence);
  return {chains: distinct(used.map(({evidence}) => evidence.chain)),
    roots: distinct(used.map(({evidence: {root, trusted}}) => ({root, trusted}))),
    times: distinct(used.map(({validationTime}) => validationTime)),
    facts: distinct(used.map(({revocations}) => revocations))};
}

// One record with every combination of the parts of a vector. The facts change fastest and the
// chain slowest. Yields the input of jwsSignatureAt; the evidence is one object for all times and
// facts. The vector is given by its name or, by its builder, as an object.
export function* combinationsOf(given, record) {
  const vector = typeof given === 'string' ? load(given) : given;
  const {chains, roots, times, facts: lists} = partsOf(vector);
  const facts = lists.map(list => revocationInput(vector, list));
  for (const chain of chains) for (const anchors of roots) {
    const evidence = chainInput(vector, {record, chain, ...anchors}, covered);
    for (const validationTime of times) for (const revocations of facts)
      yield {...holder, evidence, validationTime, revocations, deadline: vector.jwsDeadline};
  }
}
