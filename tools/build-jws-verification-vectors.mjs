// Builds vectors/jws-verification.json: a caller verifies the signature of the compact JWS in its
// outer snapshot before it asks whether a token covered it. Every Ed25519 signature and key here is
// from an earlier vector, and only the ML-DSA-87 tokens are new. Their keys exist only in memory, so
// a rebuild yields new roots and new, equally valid tokens. An optional argument names another
// output file.
import {readFileSync, writeFileSync} from 'node:fs';
import {issue, newRoot, newSigner, utcTime} from './synthetic-timestamp.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const jws = load('optional-jws.json'), renewal = load('first-token-renewal.json');
// The rules that follow, each with the vector that states it, in the order of the caller.
const named = file => Object.keys(load(file).rules).map(rule => [rule, file]);
const [FORM_OF_FACTS, ...AFTER_REVOCATION] = named('timestamp-certificate-revoked.json');
const anyInput = load('ed25519-public-key-boundary.json').anyInputSignature;
const stored = JSON.parse(Buffer.from(load('later-timestamp.json').frozenOuterSnapshotBase64, 'base64'));
const complete = JSON.parse(Buffer.from(renewal.covered.snapshotRootAndJwsKey.bytesBase64, 'base64'));

// The keys that a caller holds.
const spki = rawHex => jws.publicKeySpkiDerHex.slice(0, 24) + rawHex;
const [SMALL, NOT_CANONICAL] = anyInput.identityEncodingsHex.map(spki);
const keys = {original: jws.publicKeySpkiDerHex, another: load('direct-input.json').publicKeySpkiDerHex,
  smallOrder: SMALL, notCanonical: NOT_CANONICAL};

// The compact JWS of each snapshot. Every one but three has the signature of another JWS or
// another text, so none needs a new signature.
const url = bytes => Buffer.from(bytes).toString('base64url');
const [header, payload, signature] = jws.compactAscii.split('.');
const [reHeader, , reSignature] = jws.reserializedCompactAscii.split('.');
const bytes = Buffer.from(jws.signatureHex, 'hex');
const oneBitChanged = Buffer.from(bytes);
oneBitChanged[63] ^= 1;
const changed = [header, payload, url(oneBitChanged)].join('.');
// Sets an unused bit of the last character, which a loose reader ignores.
const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const unusedBit = text => text.slice(0, -1) + alphabet[alphabet.indexOf(text.at(-1)) ^ 1];
const withHeader = value => [url(value), payload, signature].join('.');
const headers = {
  'member-typ': '{"alg":"EdDSA","typ":"JWT"}',
  'member-kid': '{"alg":"EdDSA","kid":"1"}',
  'member-crit': '{"alg":"EdDSA","crit":["exp"]}',
  'member-b64': '{"alg":"EdDSA","b64":true}',
  'member-jwk': `{"alg":"EdDSA","jwk":{"kty":"OKP","crv":"Ed25519","x":"${
    url(Buffer.from(jws.publicKeySpkiDerHex.slice(24), 'hex'))}"}}`,
  'alg-twice': '{"alg":"EdDSA","alg":"EdDSA"}',
  'value-in-lower-case': '{"alg":"eddsa"}',
  'name-in-capitals': '{"ALG":"EdDSA"}',
  'alg-ed25519': '{"alg":"Ed25519"}',
  'alg-es256': '{"alg":"ES256"}',
  'alg-none': '{"alg":"none"}',
  'no-alg': '{}',
  'alg-not-a-string': '{"alg":["EdDSA"]}',
  'header-is-an-array': '["alg","EdDSA"]',
  'header-is-null': 'null',
  'form-feed-in-the-header': Buffer.from(jws.formFeedHeaderUtf8Hex, 'hex'),
  'no-break-space-in-the-header': Buffer.from(jws.nonBreakingSpaceHeaderUtf8Hex, 'hex'),
  'byte-order-mark-in-the-header': '\ufeff{"alg":"EdDSA"}',
  'header-not-utf-8': Buffer.from('{"alg":"EdDSA\xff"}', 'latin1'),
};
const texts = {
  original: jws.compactAscii,
  reserialized: jws.reserializedCompactAscii,
  'json-whitespace-in-the-header': jws.jsonWhitespaceCompactAscii,
  'signature-bit-changed': changed,
  'signature-for-any-input': [header, payload, url(Buffer.from(anyInput.signatureHex, 'hex'))].join('.'),
  'unused-bit-in-the-signature-text': unusedBit(jws.compactAscii),
  'padding-in-the-signature-text': jws.compactAscii + '==',
  'base64-alphabet-in-the-signature-text': [header, payload,
    signature.replaceAll('-', '+').replaceAll('_', '/')].join('.'),
  'line-end-after-the-signature': jws.compactAscii + '\n',
  'a-fourth-part': jws.compactAscii + '.AA',
  'an-empty-fourth-part': jws.compactAscii + '.',
  'signature-of-the-reserialized-jws': [header, payload, reSignature].join('.'),
  'payload-changed': [header, url(Buffer.from(anyInput.alternatePayloadHex, 'hex')), signature].join('.'),
  'header-of-the-reserialized-jws': [reHeader, payload, signature].join('.'),
  'two-parts': [header, payload].join('.'),
  'no-signature': [header, payload, ''].join('.'),
  'signature-of-63-bytes': [header, payload, url(bytes.subarray(0, 63))].join('.'),
  'signature-of-65-bytes': [header, payload, url(Buffer.concat([bytes, Buffer.of(0)]))].join('.'),
  'unused-bit-in-the-header-text': [unusedBit(reHeader), payload, reSignature].join('.'),
  'unused-bit-in-the-payload-text': [header, 'AB', signature].join('.'),
  ...Object.fromEntries(Object.entries(headers).map(([name, value]) => [name, withHeader(value)])),
  'changed-with-a-fourth-part': changed + '.AA',
};
const base64 = value => Buffer.from(value).toString('base64');
const snapshots = Object.fromEntries(Object.entries(texts).map(([name, text]) =>
  [name, base64(JSON.stringify({...stored, compactJwsBase64: base64(text)}))]));

// Certificates end on 2027-12-01 for the first root and later for the second one.
const END = utcTime('271201000000Z');
const first = newRoot({validity: [utcTime('261101000000Z'), END]});
const laterPeriod = [utcTime('261101000000Z'), utcTime('371201000000Z')];
const second = newRoot({validity: laterPeriod});
const signerFrom = (issuer, serial, validity) => newSigner({issuer, serial, ownKey: true, validity});
const signer = signerFrom(first, '51', [utcTime('261130000000Z'), END]);
const laterSigner = signerFrom(second, '52', laterPeriod);

const records = {}, tokens = {};
let serial = 0xa00;
const token = (name, record, genTime, by = signer) => {
  tokens[name] = issue(Buffer.from(records[record], 'base64'), genTime,
    (serial++).toString(16).padStart(4, '0'), undefined, {signer: by});
};
const TIMELY = '20261201000000Z';
const record = (name, snapshot, key = 'original') => {
  records[name] = base64(JSON.stringify({...complete, outerSnapshotBase64: snapshots[snapshot],
    jwsPublicKeySpkiDerBase64: base64(Buffer.from(keys[key], 'hex'))}));
  token(name, name, TIMELY);
};
const over = (name, others) => ({record: name, chain: [{token: name}], root: 'first', trusted: ['first'], ...others});

const DAY = '2026-12-15T00:00:00Z';
const READ = 'jws-not-read', VERIFIED = 'jws-not-verified', COUNTS = 'counts';
const item = (id, snapshot, key, evidence, expected, {validationTime = DAY, revocations} = {}) => ({id, validationTime,
  snapshot, key, ...(evidence && {evidence}), ...(revocations && {revocations}), expected});
const cases = [];

// The evidence is a timely token over the snapshot and the key that the caller holds.
for (const [id, expected, snapshot = id, key] of [
  ['original', COUNTS], ['reserialized', COUNTS], ['json-whitespace-in-the-header', COUNTS],
  ['signature-bit-changed', VERIFIED], ['another-ordinary-key', VERIFIED, 'original', 'another'],
  ['key-of-small-order-with-the-signature-for-any-input', VERIFIED, 'signature-for-any-input', 'smallOrder'],
  ['key-not-canonical-with-the-signature-for-any-input', VERIFIED, 'signature-for-any-input', 'notCanonical'],
  ['unused-bit-in-the-signature-text', READ], ['padding-in-the-signature-text', READ],
  ['base64-alphabet-in-the-signature-text', READ], ['line-end-after-the-signature', READ],
  ['a-fourth-part', READ], ['an-empty-fourth-part', READ],
]) {
  record(id, snapshot, key);
  cases.push(item(id, snapshot, key ?? 'original', over(id), expected));
}
// The evidence covers the original snapshot and key.
for (const id of ['signature-of-the-reserialized-jws', 'payload-changed', 'header-of-the-reserialized-jws'])
  cases.push(item(id, id, 'original', over('original'), VERIFIED));
for (const id of ['two-parts', 'no-signature', 'signature-of-63-bytes', 'signature-of-65-bytes',
  'unused-bit-in-the-header-text', 'unused-bit-in-the-payload-text', ...Object.keys(headers)])
  cases.push(item(id, id, 'original', over('original'), READ));
// The caller holds the original JWS and its key.
cases.push(
  item('evidence-with-the-changed-jws', 'original', 'original', over('signature-bit-changed'), 'snapshot-not-covered'),
  item('evidence-with-the-reserialized-jws', 'original', 'original', over('reserialized'), 'snapshot-not-covered'),
  item('evidence-with-another-key', 'original', 'original', over('another-ordinary-key'), 'jws-key-not-covered'),
  item('verified-and-no-evidence', 'original', 'original', undefined, 'no-coverage'));

// Each new result with every other one of this caller. Only these two rules fail, except that a
// record with another snapshot or key never reaches the chain.
const fact = (revokedAt, reason) => [{certificate: 'signer', revokedAt, reason}];
for (const [result, name] of [[READ, 'a-fourth-part'], [VERIFIED, 'signature-bit-changed']]) {
  const own = suffix => `${name}-${suffix}`;
  record(own('with-another-key'), name, 'another');
  token(own('before-the-certificates'), name, '20261129000000Z');
  token(own('after-the-deadline'), name, '20261210000000Z');
  records[own('renewal')] = base64(JSON.stringify({format: 'synthetic-token-renewal-record-v1',
    tokenDerBase64: tokens[name].tokenDerBase64, rootCertificateDerBase64: base64(first.certificate)}));
  token(own('renewed-too-late'), own('renewal'), '20271201000000Z', laterSigner);
  token(own('renewed-too-early'), own('renewal'), '20261130120000Z', laterSigner);
  const chain = (later, from = name, link = own('renewal')) => ({
    chain: [{token: from}, {token: own(later), record: link}], root: 'second', trusted: ['first', 'second']});
  const alone = later => over(name, {chain: [{token: own(later)}]});
  const pair = (rule, evidence, others) =>
    cases.push(item(`${result}-and-${rule}`, name, 'original', evidence, result, others));
  pair('no-coverage');
  pair('snapshot-not-covered', over('original'));
  pair('jws-key-not-covered', over(own('with-another-key')));
  pair('revocation-form', over(name), {revocations: [{}]});
  pair('no-token', over(name, {chain: []}));
  pair('renewal-record', over(name, chain('renewed-too-late', name, name)));
  pair('token-not-covered', over(name, chain('renewed-too-late', own('after-the-deadline'))));
  pair('root-not-trusted', over(name, {trusted: []}));
  pair('token-not-verified', over(name, {chain: [{token: 'original'}]}));
  pair('outside-its-certificates', alone('before-the-certificates'));
  pair('after-the-deadline', alone('after-the-deadline'));
  pair('renewed-too-late', over(name, chain('renewed-too-late')), {validationTime: '2028-06-01T00:00:00Z'});
  pair('earlier-than-the-renewed-token', over(name, chain('renewed-too-early')));
  pair('before-the-last-token', over(name), {validationTime: '2026-11-30T23:59:59Z'});
  pair('certificates-ended', over(name), {validationTime: '2028-06-01T00:00:00Z'});
  pair('token-after-revocation', over(name), {revocations: fact('2026-11-30T00:00:00Z', 4)});
  pair('not-renewed-before-revocation', over(name), {revocations: fact('2026-12-10T00:00:00Z', 1)});
}
cases.push(item(`${READ}-and-${VERIFIED}`, 'changed-with-a-fourth-part', 'original', over('original'), READ));

const vector = {
  scope: 'Whether a caller verifies the signature of the compact JWS in its outer snapshot before it asks whether a token covered it. Every Ed25519 signature and key is from an earlier vector, and none was made for this one. A test signer issued the ML-DSA-87 tokens and chose every genTime; no TSA took part, and no certificate was revoked. The rules belong to this component.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  jwsDeadline: renewal.jwsDeadline,
  rules: {
    [READ]: 'The JWS has three parts in base64url, a header whose only member is alg with the value EdDSA, and a signature of 64 bytes.',
    [VERIFIED]: 'The public key that the caller holds passes the key check, and the signature verifies under it.',
  },
  laterRules: Object.fromEntries([...named('jws-signature-at-a-validation-time.json'), FORM_OF_FACTS,
    ...named('timestamp-token-chain.json'), ...AFTER_REVOCATION]),
  keysSpkiDerHex: keys,
  snapshotsBase64: snapshots,
  certificatesDerBase64: {signer: base64(signer.certificate)},
  rootsDerBase64: {first: base64(first.certificate), second: base64(second.certificate)},
  recordsBase64: records,
  tokens,
  cases,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/jws-verification.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
