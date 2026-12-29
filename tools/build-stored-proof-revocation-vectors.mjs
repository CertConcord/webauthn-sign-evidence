// Builds vectors/stored-proof-revocations.json: facts about revoked TSA certificates for a stored log proof
// and for a change of the log key. The proofs and tokens are those of merged vectors, and so are all records but
// one, which no token covers. One certificate is a copy with another identifier of its key, whose signature does
// not fit and is not checked. No key and no signature is made, and a rebuild yields the same bytes. An optional
// argument names another output file.
import {readFileSync, writeFileSync} from 'node:fs';
import {elements} from '../reference/fixed-timestamp-token.mjs';
import {der, hex, oid, parts, seq} from './changed-certificates.mjs';

const [keyEnd, ruleOrder, older] = ['log-time-after-key-end.json', 'caller-rule-order.json', 'log-record-older.json'].map(name =>
  JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url))));
const inside = bytes => parts(elements(bytes)[0].content);
// The one certificate in a token
function certificateOf(token, {tokens} = keyEnd) {
  const signed = elements(inside(Buffer.from(tokens[token].tokenDerBase64, 'base64'))[1])[0].content;
  const [certificate, ...others] = parts(elements(elements(signed)[0].content).find(({tag}) => tag === 0xa0).content);
  if (others.length) throw new Error('More than one certificate');
  return certificate;
}
function withIdentifier(certificate, identifier) {
  const [signed, ...rest] = inside(certificate), fields = inside(signed);
  const [, bits] = inside(fields[6]);
  fields[6] = seq(seq(oid(identifier)), bits);
  return seq(seq(...fields), ...rest);
}
const token = certificateOf('stored');
const certificates = {token, sameKeyAnotherIdentifier: withIdentifier(token, '608648016503040312'), another: certificateOf('renewal'),
  firstCheckpoint: certificateOf('firstCheckpointOldKey', ruleOrder)};

const NOT_RENEWED = 'token-chain not-renewed-before-revocation', WRONG_FORM = 'token-chain revocation-form';
const AFTER = 'token-chain token-after-revocation', NOT_COVERED = 'checkpoint-not-covered', DEADLINE = 'not-before-the-deadline';
const END = '2027-06-01T00:00:00Z', AT = '2027-09-01T00:00:00Z', SUPERSEDED = 4;
// The stored tokens are of 2027-05-01T00:00:00Z.
const APRIL = '2027-04-01T00:00:00Z', AUGUST = '2027-08-01T00:00:00Z', OCTOBER = '2027-10-01T00:00:00Z';
const source = trustedUntil => ({accuracyMicros: 1000000, operatorIndependent: true, ...(trustedUntil && {trustedUntil})});
const ended = source(END), trusted = source('2050-01-01T00:00:00Z');
const evidence = (record, token = record) => ({record, chain: [{token}], root: 'first', trusted: ['first', 'second']});
const fact = (certificate, revokedAt, reason) => [{certificate, revokedAt, ...(reason !== undefined && {reason})}];
const wrongForm = [{}];

const stored = [];
const proof = (id, revocations, oldKey, {old = ended, record = 'stored', ...at} = {}) => stored.push({
  id: 'stored-proof-' + id, use: 'older-before', sources: {old, new: trusted}, validationTime: AT, ...at, evidence: evidence(record), revocations, expected: {oldKey}});
proof('another-certificate', fact('another', APRIL), 'counts');
proof('revoked-before-the-token', fact('token', APRIL), NOT_RENEWED);
proof('revoked-after-the-token', fact('token', AUGUST), NOT_RENEWED);
proof('superseded-after-the-token', fact('token', AUGUST, SUPERSEDED), 'counts');
proof('superseded-before-the-token', fact('token', APRIL, SUPERSEDED), AFTER);
proof('revoked-after-the-validation-time', fact('token', OCTOBER), 'counts');
proof('same-key-another-identifier', fact('sameKeyAnotherIdentifier', AUGUST), NOT_RENEWED);
proof('same-key-another-identifier-superseded', fact('sameKeyAnotherIdentifier', APRIL, SUPERSEDED), 'counts');
// A limit at the latest time of the token, and one at the validation time
proof('invalidity-date-at-the-token', [{certificate: 'token', revokedAt: '2027-09-01T00:00:01Z', reason: 0, invalidityDate: '2027-05-01T00:00:01Z'}], AFTER);
proof('same-key-revoked-at-the-validation-time', fact('sameKeyAnotherIdentifier', AT), NOT_RENEWED);
proof('wrong-form', wrongForm, WRONG_FORM);
// Until the end of trust, and without one, the caller does not read the facts.
proof('wrong-form-at-the-end-of-trust', wrongForm, 'counts', {validationTime: END});
proof('wrong-form-without-an-end-of-trust', wrongForm, 'counts', {old: source()});
proof('wrong-form-without-a-validation-time', wrongForm, 'no-validation-time', {validationTime: undefined});
proof('wrong-form-and-another-checkpoint', wrongForm, NOT_COVERED, {record: 'accepted'});

const change = (id, use, sources, record, revocations, oldKey, newKey, token = record) => stored.push({
  id: 'key-change-' + id, use, sources, validationTime: AT, evidence: evidence(record, token), revocations, expected: {oldKey, newKey}});
const oldEnded = {old: ended, new: trusted}, newEnded = {old: trusted, new: ended};
change('old-key-revoked-after-the-token', 'old-key-covers', oldEnded, 'commonOldKey', fact('token', AUGUST), NOT_RENEWED, DEADLINE);
change('old-key-same-key-another-identifier', 'old-key-covers', oldEnded, 'commonOldKey', fact('sameKeyAnotherIdentifier', AUGUST), NOT_RENEWED, DEADLINE);
change('old-key-superseded', 'old-key-covers', oldEnded, 'commonOldKey', fact('token', AUGUST, SUPERSEDED), 'counts', DEADLINE);
change('old-key-wrong-form', 'old-key-covers', oldEnded, 'commonOldKey', wrongForm, WRONG_FORM, DEADLINE);
// The time of each key counts on its own here. The facts do not reach a key that is still trusted, so the time of
// the new key does not depend on them until its trust ends, as the third case shows. The
// two stored records hold the checkpoint of the other change.
change('wrong-form-and-new-key-ended', 'new-key-covers', newEnded, 'commonNewKey', wrongForm, 'counts', NOT_COVERED);
change('wrong-form-and-old-key-ended', 'new-key-covers', oldEnded, 'commonOldKey', wrongForm, NOT_COVERED, 'counts');

// The record holds the checkpoint of this change under the new key. No token covers it, and none is needed, because
// the form of the facts comes before the tokens.
const {to} = older.changes.find(({id}) => id === 'new-key-covers').oldKey;
const newKeyOfTheChange = JSON.stringify({format: 'synthetic-log-time-record-v1', publicKeyRawHex: older.keys.new.publicKeyRawHex,
  checkpointNotesBase64: [older.notes[to]]});
change('new-key-wrong-form', 'new-key-covers', newEnded, 'newKeyOfTheChange', wrongForm, 'counts', WRONG_FORM, 'commonNewKey');

// The first checkpoint of this change decides for the old key, and a stored token covers it. The time of the new
// key counts, whatever the facts say about that token.
const storedEnd = [];
const first = (id, revocations, oldKey, newKey, {sources = oldEnded, trusted: anchors = ['root']} = {}) => storedEnd.push({
  id, use: 'new-key-covers', proof: '5/1', sources, validationTime: AT, evidence: {record: 'firstCheckpointOldKey',
    chain: [{token: 'firstCheckpointOldKey'}], root: 'root', trusted: anchors}, revocations, expected: {oldKey, newKey}});
first('old-key-superseded-before-the-token', fact('firstCheckpoint', '2027-01-01T00:00:00Z', SUPERSEDED), AFTER, 'counts');
first('old-key-wrong-form-and-root-not-trusted', wrongForm, WRONG_FORM, 'counts', {trusted: []});
first('old-key-wrong-form-and-new-key-not-covered', wrongForm, WRONG_FORM, 'log-key-not-covered', {sources: {old: ended, new: ended}});

const vector = {
  scope: 'Facts about revoked TSA certificates after the end of trust in a log key, for a stored proof and for a change of the log key. The proofs are those of log-record-older.json. The records, tokens and roots of stored are those of log-time-after-key-end.json, except the record newKeyOfTheChange, which is here and which no token covers. Those of storedEnd are in caller-rule-order.json. The certificate token is the one in the tokens of stored, sameKeyAnotherIdentifier a copy with the identifier of ML-DSA-65 on its key, another that of a later token, and firstCheckpoint the one in the token of storedEnd. The signature of the copy does not fit; the caller answers for the facts, so no reader checks it. No key and no signature was made, no certificate was revoked, and no TSA took part. The rules belong to this component.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  signaturesMadeForThisVector: false,
  certificatesDerBase64: Object.fromEntries(Object.entries(certificates).map(([name, bytes]) => [name, bytes.toString('base64')])),
  recordsBase64: {newKeyOfTheChange: Buffer.from(newKeyOfTheChange).toString('base64')},
  stored,
  storedEnd,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/stored-proof-revocations.json', import.meta.url), JSON.stringify(vector, null, 1) + '\n');
