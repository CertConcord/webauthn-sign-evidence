// Shared by the tests that decide on the time of a log checkpoint after the end of trust in
// the log key; no reference module imports it.
import {readFileSync} from 'node:fs';
import {readLogTimeRecord} from './covered-record.mjs';
import {chainInput, tokenChain} from './token-chain.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const micros = text => BigInt(Date.parse(text)) * 1000n;
export const keyEnd = JSON.parse(read('log-time-after-key-end.json'));

// Example decision on a time that meets the six conditions for the time of a log checkpoint.
// decided has the checkpoint note whose time is used, that time in microseconds, and the key
// that signed it. trustedUntil is what the relying party has configured for that same key.
// After it, an ML-DSA-87 token must have covered the note and the key before it. evidence
// has the covered record and the chain of tokens. Returns 'counts' or the name of the first
// rule that fails, followed by the rule of the chain if that one fails.
export function afterKeyEnd(decided, trustedUntil, validationTime, evidence) {
  if (trustedUntil === undefined) return ['counts'];
  if (validationTime === undefined) return ['no-validation-time'];
  if (micros(validationTime) <= micros(trustedUntil)) return ['counts'];
  if (evidence === undefined) return ['log-key-ended'];
  let held;
  try {
    held = readLogTimeRecord(evidence.record);
  } catch {
    return ['time-record'];
  }
  if (held.publicKeyRawHex !== decided.publicKeyRawHex) return ['log-key-not-covered'];
  if (!held.notes.some(note => note.equals(decided.note))) return ['checkpoint-not-covered'];
  const chain = tokenChain({...evidence, deadline: trustedUntil, validationTime});
  if (chain.result !== 'counts') return ['token-chain', chain.result];
  return [decided.time <= chain.latest ? 'counts' : 'checkpoint-after-the-token'];
}

// The bytes that the evidence of a case names.
export const evidenceBytes = evidence =>
  chainInput(keyEnd, evidence, {operation: read('operation-evidence.json')});
