import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync, readFileSync, rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import {fileURLToPath} from 'node:url';
import {elements} from './fixed-timestamp-token.mjs';
import {keyEnd} from './log-key-end.mjs';
import {ruleOrder} from './log-time.mjs';

const path = new URL('../vectors/stored-proof-revocations.json', import.meta.url);
const vector = JSON.parse(readFileSync(path));
const base64 = value => Buffer.from(value, 'base64');
const inside = bytes => elements(elements(bytes)[0].content);

test('the certificates are those of the stored tokens and a copy with another identifier of its key', () => {
  const {token, sameKeyAnotherIdentifier, another, firstCheckpoint} = Object.fromEntries(
    Object.entries(vector.certificatesDerBase64).map(([name, value]) => [name, base64(value)]));
  const used = new Set(vector.stored.map(({evidence}) => evidence.chain.map(link => link.token)).flat());
  for (const name of used) assert(base64(keyEnd.tokens[name].tokenDerBase64).includes(token), name);
  for (const {evidence: {chain: [link]}} of vector.storedEnd)
    assert(base64(ruleOrder.tokens[link.token].tokenDerBase64).includes(firstCheckpoint));
  assert(base64(keyEnd.tokens.renewal.tokenDerBase64).includes(another));
  const fieldsOf = bytes => {
    const [signed, ...rest] = inside(bytes), fields = elements(signed.content);
    const [algorithm, bits] = elements(fields[6].content);
    return {algorithm: algorithm.raw.toString('hex'), bits: bits.raw,
      others: [...fields.slice(0, 6), ...fields.slice(7), ...rest].map(({raw}) => raw)};
  };
  const [own, copy, other] = [token, sameKeyAnotherIdentifier, another].map(fieldsOf);
  assert.deepEqual([copy.bits, copy.others], [own.bits, own.others]);
  assert.deepEqual([own.algorithm, copy.algorithm], ['300b0609608648016503040313', '300b0609608648016503040312']);
  assert.notDeepEqual(other.bits, own.bits);
});

test('the vector states its inputs, uses each certificate, and its builder gives the same bytes again', () => {
  assert.deepEqual([vector.issuedByTsa, vector.timesAreSynthetic, vector.signaturesMadeForThisVector], [false, true, false]);
  const named = [...vector.stored, ...vector.storedEnd].flatMap(({revocations}) => revocations.flatMap(({certificate}) => certificate ?? []));
  assert.deepEqual([...new Set(named)].sort(), Object.keys(vector.certificatesDerBase64).sort());
  const directory = mkdtempSync(join(tmpdir(), 'webauthn-stored-proof-revocations-'));
  try {
    const copy = join(directory, 'vector.json');
    const builder = fileURLToPath(new URL('../tools/build-stored-proof-revocation-vectors.mjs', import.meta.url));
    const result = spawnSync(process.execPath, [builder, copy], {encoding: 'utf8', timeout: 120_000});
    assert.equal(result.status, 0, result.stderr);
    assert(readFileSync(copy).equals(readFileSync(path)), 'other bytes');
  } finally {
    rmSync(directory, {recursive: true, force: true, maxRetries: 10});
  }
});
