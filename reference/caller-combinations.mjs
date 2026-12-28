// Shared by the test and the builder of the rule pairs of the callers; no reference module imports it.
import {readFileSync} from 'node:fs';
import {countsAt, firstTokenAt, operationSignatureAt, readFirst, rsaRootOf, verified} from './timed-callers.mjs';
import {chainInput, revocationInput} from './token-chain.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const load = name => JSON.parse(read(name));
const base64 = value => Buffer.from(value, 'base64');

// The bytes that a first token covers, by the names of the vector.
export const sources = {
  operation: read('operation-evidence.json'),
  previousCheckpoint: base64(load('log-checkpoint-coverage.json').covered.previousCheckpoint.bytesBase64),
  otherKeyAndCheckpoint: base64(load('caller-rule-order.json').recordsBase64.otherKeyAndCheckpoint),
  snapshotAndRoot: base64(load('first-token-renewal.json').covered.snapshotAndRoot.bytesBase64),
};

// The renewal record that holds a token and its root, for a token and a root in base64.
export const renewalRecord = (token, root) => Buffer.from(JSON.stringify({format: 'synthetic-token-renewal-record-v1',
  tokenDerBase64: token, rootCertificateDerBase64: root}));

// The input of a caller. A chain has the short names of the parts: a token and, after the first one,
// the token that its record holds. The record 'unreadable' has no form that a reader accepts. over has the
// bytes that a first token covers.
export function evidenceOf(vector, record, chain, {root, trusted}, over = sources) {
  const held = name => name === 'unreadable' ? Buffer.from('{}') :
    renewalRecord(vector.tokens[record][name].tokenDerBase64, vector.rootsDerBase64.root);
  const named = {...over, ...Object.fromEntries(chain.slice(1).map(link => [link.holds, held(link.holds)]))};
  return chainInput({...vector, tokens: vector.tokens[record]}, {record, root, trusted,
    chain: chain.map(({token, holds}) => ({token, ...(holds && {record: holds})}))}, named);
}

// Every combination of the parts for one record, or without evidence. The facts change fastest and the
// chain slowest. The evidence is one object for all times and facts.
export function* combinationsOf(vector, record) {
  const {chains, roots, times, facts} = vector.parts;
  const lists = facts.map(({revocations}) => revocationInput(vector, revocations));
  const evidences = record === undefined ? [undefined] :
    chains.flatMap(chain => roots.map(anchors => evidenceOf(vector, record, chain, anchors)));
  for (const evidence of evidences) for (const validationTime of times) for (const revocations of lists)
    yield {evidence, validationTime, revocations};
}

// The stored RSA response never changes here, so it is read and verified once under each root.
const firsts = new Map();
function readOnce(outer, root) {
  const name = root.raw.toString('hex');
  if (!firsts.has(name)) firsts.set(name, readFirst(outer, root));
  return firsts.get(name);
}

// The result of the caller that a run or a case names.
export function resultOf({caller, rsaRoot, signature}, {evidence, validationTime, revocations}) {
  if (caller === 'rsaToken') return firstTokenAt(validationTime, evidence, undefined, revocations, rsaRootOf(rsaRoot), readOnce);
  if (caller === 'operationSignature') return operationSignatureAt(validationTime, evidence, revocations);
  return countsAt(verified[signature], evidence && {...evidence, revocations}, validationTime);
}
