// Builds vectors/jws-signature-beside-the-rsa-token.json: the JWS signature counts whatever the RSA
// token beside it is. The RSA responses are the stored one and changed copies of it, which are not
// valid; no RSA or Ed25519 signature is made. Only the ML-DSA-87 tokens are new. Their keys exist
// only in memory, so a rebuild yields new roots and new, equally valid tokens. The combinations use
// two earlier vectors and stay the same. An optional argument names another output file.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {combinationsOf, recordsOf} from '../reference/evidence-combinations.mjs';
import {jwsSignatureAt} from '../reference/jws-signature.mjs';
import {issue, newRoot, newSigner, utcTime} from './synthetic-timestamp.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const base64 = value => Buffer.from(value).toString('base64');
const renewal = load('first-token-renewal.json');
const stored = JSON.parse(Buffer.from(load('later-timestamp.json').frozenOuterSnapshotBase64, 'base64'));
const complete = JSON.parse(Buffer.from(renewal.covered.snapshotRootAndJwsKey.bytesBase64, 'base64'));
const response = Buffer.from(stored.timestampResponseDerBase64, 'base64');

// The response with other text at the one place that holds the first text.
function withText(from, to) {
  const at = response.indexOf(from);
  assert(at > 0 && response.indexOf(from, at + 1) < 0 && from.length === to.length);
  const changed = Buffer.from(response);
  changed.write(to, at, 'latin1');
  return changed;
}
const GEN_TIME = '20261127013340Z', END = '361124013333Z';
const lastBit = Buffer.from(response);
lastBit[lastBit.length - 1] ^= 1;
const responses = {
  original: response,
  'time-one-second-before-the-jws-deadline': withText(GEN_TIME, '20261201235959Z'),
  'time-at-the-jws-deadline': withText(GEN_TIME, '20261202000000Z'),
  'time-one-second-after-the-jws-deadline': withText(GEN_TIME, '20261202000001Z'),
  'tsa-certificate-ended': withText(END, '261130000000Z'),
  'signature-bit-changed': lastBit,
  'one-byte': Buffer.of(0),
};
const snapshots = Object.fromEntries(Object.entries(responses).map(([name, bytes]) =>
  [name, base64(JSON.stringify({...stored, timestampResponseDerBase64: base64(bytes)}))]));
const records = Object.fromEntries(Object.entries(snapshots).map(([name, snapshot]) =>
  [name, base64(JSON.stringify({...complete, outerSnapshotBase64: snapshot}))]));

const period = [utcTime('261101000000Z'), utcTime('371201000000Z')];
const root = newRoot({validity: period});
const signer = newSigner({issuer: root, serial: '61', ownKey: true, validity: period});
const tokens = {}, cases = [];
let serial = 0xb00;
function add(id, snapshot, firstToken, genTime, validationTime, testDeadline) {
  tokens[id] = issue(Buffer.from(records[snapshot], 'base64'), genTime,
    (serial++).toString(16).padStart(4, '0'), undefined, {signer});
  cases.push({id, validationTime, snapshot, ...(testDeadline && {testDeadline}),
    evidence: {record: snapshot, chain: [{token: id}], root: 'root', trusted: ['root']},
    rsaTokenIsValid: snapshot === 'original', expected: {jwsSignature: 'counts', firstToken}});
}
for (const [id, snapshot, firstToken] of [
  ['rsa-response-unchanged', 'original', 'counts'],
  ['rsa-time-one-second-before-the-jws-deadline', 'time-one-second-before-the-jws-deadline', 'message-digest'],
  ['rsa-time-at-the-jws-deadline', 'time-at-the-jws-deadline', 'message-digest'],
  ['rsa-time-one-second-after-the-jws-deadline', 'time-one-second-after-the-jws-deadline', 'message-digest'],
  ['tsa-certificate-ended-before-the-token', 'tsa-certificate-ended', 'certificate-chain'],
  ['rsa-signature-bit-changed', 'signature-bit-changed', 'signature'],
  ['rsa-response-of-one-byte', 'one-byte', 'response-form'],
]) add(id, snapshot, firstToken, '20261201000000Z', '2026-12-15T00:00:00Z');
for (const [id, genTime] of [
  ['token-one-second-before-the-end-of-the-tsa-certificate', '20361124013332Z'],
  ['token-at-the-end-of-the-tsa-certificate', '20361124013333Z'],
  ['token-one-second-after-the-end-of-the-tsa-certificate', '20361124013334Z'],
]) add(id, 'original', 'after-the-deadline', genTime, '2036-12-15T00:00:00Z', '2036-12-31T00:00:00Z');

// Chains in which several rules of the chain fail together. A signer has its own validity period;
// a later token covers the token before it, another token, or a record that names no token.
const signers = {
  narrow: newSigner({issuer: root, serial: '62', ownKey: true, validity: [utcTime('261115000000Z'), utcTime('261212000000Z')]}),
  future: newSigner({issuer: root, serial: '63', ownKey: true, validity: [utcTime('261220000000Z'), utcTime('371201000000Z')]}),
  wide: signer,
};
const chainToken = (name, by, genTime, record) => {
  tokens[name] = issue(Buffer.from(records[record], 'base64'), genTime, (serial++).toString(16).padStart(4, '0'),
    undefined, {signer: signers[by]});
  records['renewal-of-' + name] = base64(JSON.stringify({format: 'synthetic-token-renewal-record-v1',
    tokenDerBase64: tokens[name].tokenDerBase64, rootCertificateDerBase64: base64(root.certificate)}));
};
chainToken('timely', 'narrow', '20261201000000Z', 'original');
chainToken('outside-and-late', 'future', '20261210000000Z', 'original');
chainToken('after-its-end', 'narrow', '20261216000000Z', 'original');
chainToken('late', 'narrow', '20261210000000Z', 'original');
chainToken('late-and-wide', 'wide', '20261210000000Z', 'original');
chainToken('another-record', 'wide', '20261201000000Z', 'one-byte');
chainToken('timely-then-late', 'wide', '20261215000000Z', 'renewal-of-timely');
chainToken('timely-then-late-and-outside', 'future', '20261215000000Z', 'renewal-of-timely');
chainToken('timely-then-early', 'wide', '20261120000000Z', 'renewal-of-timely');
chainToken('timely-then-early-and-outside', 'future', '20261120000000Z', 'renewal-of-timely');
chainToken('late-then-late', 'wide', '20261215000000Z', 'renewal-of-late');
chainToken('late-then-early', 'wide', '20261201000000Z', 'renewal-of-late-and-wide');
chainToken('after-its-end-then-early', 'wide', '20261214000000Z', 'renewal-of-after-its-end');
chainToken('another-record-then-outside', 'future', '20261215000000Z', 'renewal-of-another-record');
chainToken('another-record-then-timely', 'narrow', '20261205000000Z', 'renewal-of-another-record');
chainToken('late-then-earlier', 'wide', '20261201000000Z', 'renewal-of-timely-then-late');
chainToken('third-late', 'wide', '20261215000000Z', 'renewal-of-another-record-then-timely');
chainToken('third-early', 'wide', '20261120000000Z', 'renewal-of-another-record-then-timely');
const [T, O, L, X, Y] = ['timely', 'outside-and-late', 'late-and-wide', 'another-record', 'another-record-then-timely'];
const link = (name, before) => ({token: name, record: 'renewal-of-' + before});
const revokedAt = '2026-11-10T00:00:00Z';
const factsWith = reason => Object.keys(signers).map(certificate => ({certificate, revokedAt, reason}));
const parts = {
  chains: [[{token: T}], [{token: O}], [{token: 'after-its-end'}],
    [{token: T}, link('timely-then-late', T)], [{token: T}, link('timely-then-late-and-outside', T)],
    [{token: T}, link('timely-then-early', T)], [{token: T}, link('timely-then-early-and-outside', T)],
    [{token: 'late'}, link('late-then-late', 'late')], [{token: L}, link('late-then-early', L)],
    [{token: 'after-its-end'}, link('after-its-end-then-early', 'after-its-end')],
    [{token: O}, link('timely-then-late', T)], [{token: L}, link('timely-then-early', T)],
    [{token: X}, link('another-record-then-outside', X)],
    [{token: X}, link(Y, X), link('third-late', Y)], [{token: X}, link(Y, X), link('third-early', Y)],
    [{token: 'late'}, link('timely-then-late', T)],
    [{token: T}, {token: X, record: 'one-byte'}, link('another-record-then-outside', X)],
    [{token: T}, {token: X, record: 'one-byte'}, link('timely-then-late', T)],
    [{token: T}, {token: T, record: 'one-byte'}, link('timely-then-late', T)],
    [{token: T}, {token: T, record: 'original'}, link('timely-then-late', T)],
    [{token: T}, {token: T, record: 'original'}, link('timely-then-early', T)],
    [{token: 'late'}, link('late-then-late', 'late'), {token: X, record: 'one-byte'}],
    [{token: T}, link('timely-then-late', T), link('late-then-earlier', 'timely-then-late')],
    [{token: L}, {token: X, record: 'renewal-of-' + L}]],
  roots: [{root: 'root', trusted: ['root']}, {root: 'root', trusted: []}],
  times: ['2026-11-18T00:00:00Z', '2026-12-05T00:00:00Z', '2026-12-14T00:00:00Z', '2026-12-25T00:00:00Z',
    '2038-01-01T00:00:00Z'],
  facts: [{}, {revocations: [{}]}, {revocations: factsWith(4)}, {revocations: factsWith(1)},
    {revocations: [...factsWith(4), ...factsWith(1)]}],
};
const own = {parts, tokens, jwsDeadline: renewal.jwsDeadline, recordsBase64: records,
  certificatesDerBase64: Object.fromEntries(Object.entries(signers).map(([name, {certificate}]) => [name, base64(certificate)])),
  rootsDerBase64: {root: base64(root.certificate)}};
const usedRecords = new Set([...Object.keys(snapshots), ...parts.chains.flat().flatMap(({record}) => record ?? [])]);
for (const name of Object.keys(records)) if (!usedRecords.has(name)) delete records[name];

const NEW = 'jws-signature-beside-the-rsa-token.json';
const VERIFIED = 'jws-verification.json', TIMED = 'jws-signature-at-a-validation-time.json';
const combinations = [...recordsOf(VERIFIED).map(record => [VERIFIED, record]), [TIMED, 'snapshotRootAndJwsKey'],
  [NEW, 'original']]
  .map(([vector, record]) => {
    const found = Array.from(combinationsOf(vector === NEW ? own : vector, record), jwsSignatureAt), results = {};
    for (const result of found) results[result] = (results[result] ?? 0) + 1;
    return {id: `${vector.slice(0, -5)}-${record}`, vector, record, count: found.length, results,
      sha256: createHash('sha256').update(found.join('\n')).digest('hex')};
  });

const vector = {
  scope: 'Whether the decision on the JWS signature at a validation time depends on the RSA token in the same outer snapshot, and the results of that decision for many combinations of evidence. The changed RSA responses are not valid; no RSA or Ed25519 signature was made. A test signer issued the ML-DSA-87 tokens and chose every genTime; no TSA took part. The rules belong to this component.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  jwsDeadline: renewal.jwsDeadline,
  timestampDeadline: renewal.timestampDeadline,
  aboutTestDeadline: 'testDeadline replaces jwsDeadline in one case. It is a value for the test and no policy: the deadline for Ed25519 stays jwsDeadline.',
  aboutCombinations: 'Each item takes one record of the named vector with every chain, pair of root and trusted, validationTime and revocations in the cases of that vector that have evidence. Each of these four lists has no repeats and the order of first use, and absent revocations are a value of their own. If the named vector is this one, the four lists are those in parts. The chain changes slowest and the revocations fastest. The caller holds the snapshot and the key with the name original in jws-verification.json. The text of a result is counts or the name of the rule. sha256 is over these texts in UTF-8, joined by one line feed, with none at the end.',
  laterRules: load(VERIFIED).laterRules,
  snapshotsBase64: snapshots,
  certificatesDerBase64: own.certificatesDerBase64,
  rootsDerBase64: own.rootsDerBase64,
  recordsBase64: records,
  tokens,
  cases,
  parts,
  combinations,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/jws-signature-beside-the-rsa-token.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
