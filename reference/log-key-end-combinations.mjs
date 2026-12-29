// Shared by the test and the builder of the rule pairs for a log key that has ended; no reference module imports it.
import {evidenceOf} from './caller-combinations.mjs';
import {keyEnd} from './log-key-end.mjs';
import {configured, coverage, coverageAt} from './log-time.mjs';
import {revocationInput} from './token-chain.mjs';

// The bytes that a first token covers. The vector holds the first record, and the others are those of the
// log key end vector.
export const recordsOf = vector => ({everyCheckpoint: Buffer.from(vector.recordsBase64.everyCheckpoint, 'base64'),
  ...Object.fromEntries(Object.entries({anotherCheckpoint: 'anotherTime', anotherKey: 'anotherKey', olderFormat: 'olderFormat'})
    .map(([name, stated]) => [name, Buffer.from(keyEnd.recordsBase64[stated], 'base64')]))});

// The evidence of a case or of a run, with the facts beside its chain.
export const keyEndEvidence = (vector, {record, chain, ...anchors}, revocations) =>
  ({...evidenceOf(vector, record, chain, anchors, recordsOf(vector)), revocations: revocationInput(vector, revocations)});

// Every combination of the parts for one record, or the times alone without evidence. The facts change fastest
// and the chain slowest. A time of null stands for a caller without a validation time.
export function* keyEndCombinations(vector, record) {
  const {chains, roots, times, facts} = vector.parts;
  const evidences = record === undefined ? [[undefined]] : chains.flatMap(chain => roots.map(anchors => {
    const evidence = keyEndEvidence(vector, {record, chain, ...anchors});
    return facts.map(({revocations}) => ({...evidence, revocations: revocationInput(vector, revocations)}));
  }));
  for (const list of evidences) for (const time of times) for (const evidence of list)
    yield {evidence, validationTime: time ?? undefined};
}

// The conditions on the time of a checkpoint do not depend on the evidence, so each proof is verified once
// for each configuration and time.
const decisions = new Map();
function coverageOnce(proof, timeSource, validationTime, checked) {
  const key = JSON.stringify([proof, timeSource, typeof validationTime, String(validationTime)]);
  if (!decisions.has(key)) {
    let decided;
    const result = coverage(proof, timeSource, validationTime, value => { decided = value; });
    decisions.set(key, {result, decided});
  }
  const {result, decided} = decisions.get(key);
  if (decided) checked(decided);
  return result;
}

// The result of the caller for one of the logs. A rule of the chain follows the name token-chain. A time of
// null stands for none, as in the vector.
export const keyEndResult = (vector, log, {evidence, validationTime}) => coverageAt(vector.parts.logs[log].proof,
  configured(vector.parts.logs[log].timeSource), validationTime ?? undefined, evidence, coverageOnce).join(' ');
