// Builds vectors/timestamp-certificate-critical-extension.json: a critical extension that the
// readers do not process, in the certificate that signs a timestamp token and in the root. The
// ML-DSA-87 tokens and certificates are signed with keys that exist only in memory, so a rebuild
// yields new, equally valid ones. The RSA cases are changed copies of the stored root and
// response and need no signature. An optional argument names another output file.
import {createHash, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {elements} from '../reference/fixed-timestamp-token.mjs';
import {TRUE, cat, changedCertificates, der, hex, octets, oid, parts, seq,
  signerChanges} from './changed-certificates.mjs';
import {issue, newRoot, newSigner, utcTime} from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const operation = read('operation-evidence.json');
const stored = JSON.parse(read('rsa-timestamp-response.json'));
const base64 = value => value.toString('base64'), bytes = value => Buffer.from(value, 'base64');

// 2.999.3 and 2.999.4 are in the arc reserved for examples.
const unknown = (...critical) => seq(oid('883703'), ...critical, octets(hex('0500')));
const X = unknown(), C = unknown(TRUE);
const OTHER = seq(oid('883704'), octets(hex('0500')));
const TIMESTAMPING = seq(oid('2b06010505070308'));
const purposes = (...critical) => seq(oid('551d25'), ...critical, octets(TIMESTAMPING));
const nameConstraints = (...critical) => seq(oid('551d1e'), ...critical, octets(hex('3000')));
// 2.999.128 to 2.999.383, each once
const many = Array.from({length: 256}, (_, index) => {
  const number = 128 + index;
  return seq(der(0x06, hex('8837'), Buffer.from([0x80 | number >> 7, number & 0x7f])), octets(hex('0500')));
});
// Where the extension stands among the known ones, and whether it is critical.
const places = ([first, ...rest]) => ({
  'before-the-known-ones': [X, first, ...rest],
  'between-the-known-ones': [first, X, ...rest],
  'after-the-known-ones': [first, ...rest, X],
  '256-different-ones': [first, ...rest, ...many],
  'critical-before-the-known-ones': [C, first, ...rest],
  'critical-between-the-known-ones': [first, C, ...rest],
  'critical-after-the-known-ones': [first, ...rest, C],
  'critical-before-one-that-is-not': [first, ...rest, C, OTHER],
  'critical-after-one-that-is-not': [first, ...rest, OTHER, C],
  'critical-after-256-that-are-not': [first, ...rest, ...many, C],
});
const accepted = id => !id.startsWith('critical-');

const validity = [utcTime('261101000000Z'), utcTime('351201000000Z')];
const authority = newRoot({validity});
let serial = 0x6100;
function withExtensions(certificate, list) {
  const [tbs, algorithm] = elements(elements(certificate)[0].content);
  const signed = seq(...parts(tbs.content).slice(0, -1), der(0xa3, seq(...list)));
  return seq(signed, algorithm.raw, der(3, hex('00'), sign(null, signed, authority.key.privateKey)));
}
const extensionsOf = certificate =>
  parts(elements(elements(elements(elements(certificate)[0].content)[0].content).at(-1).content)[0].content);
function signerWith(change) {
  const signer = newSigner({issuer: authority, serial: (serial++).toString(16), validity});
  return {...signer, certificate: withExtensions(signer.certificate, change(extensionsOf(signer.certificate)))};
}
const known = extensionsOf(newSigner({issuer: authority, validity}).certificate);
const rootKnown = extensionsOf(authority.certificate);

// The tokens over the operation record, one for each signer certificate
const signers = {issued: signerWith(list => list)};
for (const [id, list] of Object.entries(places(known))) signers[id] = signerWith(() => list);
signers['only-this-one'] = signerWith(() => [X]);
signers['critical-only-this-one'] = signerWith(() => [C]);
const tokens = {}, recordsBase64 = {}, cases = [];
function keep(name, covered, genTime, signer, number) {
  const {tokenDerSha256, tokenDerBase64} = issue(covered, genTime, number, undefined, {signer: signers[signer]});
  tokens[name] = {genTime, accuracySeconds: 1, tokenDerSha256, tokenDerBase64};
}
const roots = {root: authority.certificate};
for (const id of Object.keys(signers)) {
  keep(id, operation, '20261130000000Z', id, '0901');
  cases.push({id: 'signer-' + id, token: id, root: 'root', expected: id === 'only-this-one' ? 'key-purpose' :
    accepted(id) ? 'read' : 'signer-form'});
}
const [constraints, usage] = rootKnown;
const rootLists = {...places(rootKnown),
  'only-this-one': [X], 'critical-only-this-one': [C],
  purposes: [constraints, usage, purposes()], 'critical-purposes': [constraints, usage, purposes(TRUE)]};
const rootRule = {'only-this-one': 'certificate-chain', 'critical-purposes': 'certificate-chain'};
for (const [id, list] of Object.entries(rootLists)) {
  roots[id] = withExtensions(authority.certificate, list);
  cases.push({id: 'root-' + id, token: 'issued', root: id,
    expected: rootRule[id] ?? (accepted(id) ? 'read' : 'root-form')});
}

// A chain of two tokens, where the extension is in the first or the second certificate or in the root
function renew(name, earlier, signer) {
  recordsBase64[name] = base64(Buffer.from(JSON.stringify({format: 'synthetic-token-renewal-record-v1',
    tokenDerBase64: tokens[earlier].tokenDerBase64, rootCertificateDerBase64: base64(authority.certificate)}), 'utf8'));
  keep(name, bytes(recordsBase64[name]), '20270301000000Z', signer, '0902');
}
const LAST = 'after-the-known-ones', BAD = 'token-not-verified';
renew('renewed', 'issued', 'issued');
renew('renewed-with-the-extension', 'issued', LAST);
renew('renewed-with-the-critical-extension', 'issued', 'critical-' + LAST);
renew('first-with-the-extension', LAST, 'issued');
renew('first-with-the-critical-extension', 'critical-' + LAST, 'issued');
const chains = [['renewed', 'counts', 'issued'], ['renewed-with-the-extension', 'counts', 'issued'],
  ['renewed-with-the-critical-extension', BAD, 'issued'], ['first-with-the-extension', 'counts', LAST],
  ['first-with-the-critical-extension', BAD, 'critical-' + LAST]].map(([id, expected, first]) => ({id,
  validationTime: '2028-01-01T00:00:00Z', evidence: {record: 'operation', root: 'root', trusted: ['root'],
    chain: [{token: first}, {token: id, record: id}]}, expected}));

// The fields after the public key alone, for the two rules on the purpose
const form = (id, expected, ...list) =>
  ({id, afterPublicKeyHex: der(0xa3, seq(...list)).toString('hex'), expected});
const forms = Object.entries(places(known)).map(([id, list]) =>
  form(id, accepted(id) ? 'read' : 'key-purpose', ...list));
const identifier = (last, ...critical) => seq(oid('551d' + last), ...critical, octets(octets(hex('01'))));
forms.push(
  form('critical-flag-false', 'key-purpose', ...known, unknown(hex('010100'))),
  form('critical-flag-not-der-true', 'key-purpose', ...known, unknown(hex('010101'))),
  form('two-values', 'key-purpose', ...known, seq(oid('883703'), octets(hex('0500')), octets(hex('0500')))),
  form('no-value', 'key-purpose', ...known, seq(oid('883703'))),
  form('subject-key-identifier', 'read', ...known, identifier('0e')),
  form('critical-subject-key-identifier', 'key-purpose', ...known, identifier('0e', TRUE)),
  form('name-constraints', 'read', ...known, nameConstraints()),
  form('critical-name-constraints', 'key-purpose', ...known, nameConstraints(TRUE)));

// Changed copies of the stored RSA root, which the caller configures
const rsaRoot = bytes(stored.rootsDerBase64.root), rsaSigner = bytes(stored.rootsDerBase64.signer);
const item = stored.cases.find(({id}) => id === 'stored-response'), response = bytes(item.responseDerBase64);
const none = {label: 'CertConcord Synthetic TSA Root', otherAlgorithm: X, outerAlgorithms: {}, innerAlgorithms: {},
  serialNumber: {id: 'serial', value: hex('020101')}};
const ofRoot = changedCertificates(rsaRoot, none);
const rsaKnown = extensionsOf(rsaRoot), [ski, aki, ca, sign_] = rsaKnown;
const asCritical = raw => {
  const [type, value] = parts(elements(raw)[0].content);
  return seq(type, TRUE, value);
};
function changesWith(list) {
  ofRoot.extensions('x', 'read', ...list);
  return ofRoot.roots.pop().changes;
}
const rsaRoots = Object.entries({...places(rsaKnown), 'only-this-one': [X], 'critical-only-this-one': [C],
  purposes: [...rsaKnown, purposes()], 'critical-purposes': [...rsaKnown, purposes(TRUE)],
  'critical-subject-key-identifier': [asCritical(ski), aki, ca, sign_],
  'critical-authority-key-identifier': [ski, asCritical(aki), ca, sign_],
}).map(([id, list]) => ({id, changes: changesWith(list),
  expected: accepted(id) && id !== 'only-this-one' ? 'read' : 'certificate-chain'}));

// Changed copies of the stored RSA response. The change of the certificate breaks its signature, so
// certificate-chain shows that the rule on the purpose has passed.
const signerKnown = extensionsOf(rsaSigner);
const rsaResponses = Object.entries({...places(signerKnown),
  'critical-subject-key-identifier': signerKnown.map((raw, index) => index === 3 ? asCritical(raw) : raw),
  'critical-authority-key-identifier': signerKnown.map((raw, index) => index === 4 ? asCritical(raw) : raw),
}).map(([id, list]) => ({id, changes: signerChanges(response, rsaSigner, list),
  expected: accepted(id) ? 'certificate-chain' : 'certificate-purpose'}));

const digest = value => createHash('sha256').update(value).digest('hex');
const vector = {
  scope: 'A critical extension that the readers do not process, in the certificate of the signer or in the root. The ML-DSA-87 tokens have valid signatures. The RSA cases are changed copies of the root and the response of the case stored-response in rsa-timestamp-response.json. A test signer issued the ML-DSA-87 tokens and chose every time; no TSA took part.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  operationDeadline: JSON.parse(read('timestamp-token-chain.json')).classicalDeadline,
  rules: {
    'signer-form': 'The certificate in the token has the form of the draft, without a critical extension that the readers do not process.',
    'root-form': 'The root has the form of the draft, without a critical extension that the readers do not process.',
    'certificate-chain': 'The root is a CA certificate that may sign certificates, does not limit its use by critical purposes, and has issued the certificate in the token.',
    'key-purpose': 'The certificate has exactly one critical extended key usage with only the timestamping purpose, and no other critical extension than basic constraints and key usage.',
    'certificate-purpose': 'The rule of the RSA response vector for the purpose, which includes key-purpose.',
  },
  // The results that earlier vectors state by the earlier rule. Their bytes do not change.
  superseded: [
    {vector: 'timestamp-certificate-purpose.json', group: 'forms', id: 'unknown-critical-extension', stated: 'read', expected: 'key-purpose'},
    {vector: 'timestamp-certificate-purpose.json', group: 'cases', id: 'unknown-critical-extension', stated: 'read', expected: 'signer-form'},
    {vector: 'timestamp-certificate-purpose.json', group: 'rsa', id: 'rsa-unknown-critical-extension', stated: 'certificate-chain', expected: 'certificate-purpose'},
    {vector: 'timestamp-certificate-form.json', group: 'roots', id: 'extension-unknown-and-critical', stated: 'read', expected: 'root-form'},
  ],
  rsaRootSha256: digest(rsaRoot),
  rsaResponseSha256: digest(response),
  rootsDerBase64: Object.fromEntries(Object.entries(roots).map(([id, value]) => [id, base64(value)])),
  recordsBase64,
  tokens,
  cases,
  chains,
  forms,
  rsaRoots,
  rsaResponses,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/timestamp-certificate-critical-extension.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
