// Builds vectors/timestamp-signed-attributes.json: how often a signed attribute appears in a
// timestamp token, how many values it has, and which algorithms an algorithm protection
// attribute names. The ML-DSA-87 tokens are signed with keys that
// exist only in memory, so a rebuild yields new, equally valid ones. The RSA cases are changed
// copies of the stored response, so the signature over their attributes is not valid. An
// optional argument names another output file.
import {createHash} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {elements} from '../reference/fixed-timestamp-token.mjs';
import {der, hex, oid, seq} from './changed-certificates.mjs';
import {issue, newRoot, newSigner, utcTime} from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const operation = read('operation-evidence.json');
const stored = JSON.parse(read('rsa-timestamp-response.json'));
const item = stored.cases.find(({id}) => id === 'stored-response');
const response = Buffer.from(item.responseDerBase64, 'base64');
const base64 = value => value.toString('base64');

const attribute = (type, ...values) => seq(oid(type), der(0x31, ...values));
const TIME = '2a864886f70d010905', UNKNOWN = '883704';
// RFC 6211 prints the first identifier of the algorithm protection, and IANA registers the second.
const PROTECTION = '2a864886f70d010934', REGISTERED = '2a864886f70d0109100234';
const time = utcTime('261130000000Z'), otherTime = utcTime('261130000001Z');
const NULL = hex('0500'), ONE = hex('020101');
const typeOf = raw => elements(elements(raw)[0].content)[0].content.toString('hex');

const damaged = value => Buffer.concat([value.subarray(0, 1), Buffer.from([value[1] + 1]), value.subarray(2)]);

// Each change takes the attributes without the type and the value that the type has.
const changes = (name, type, value, other) => [
  [name + '-absent', []],
  [name + '-with-one-value', [attribute(type, value)]],
  [name + '-without-a-value', [attribute(type)]],
  [name + '-with-the-same-value-twice', [attribute(type, value, value)]],
  [name + '-with-two-values', [attribute(type, value, other)]],
  // One element whose length is one more than its content has
  [name + '-with-a-damaged-value', [attribute(type, damaged(value))]],
  [name + '-twice', [attribute(type, value), attribute(type, value)]],
  [name + '-twice-with-other-values', [attribute(type, value), attribute(type, other)]],
];
// The algorithms of the two tokens and others. Each is an AlgorithmIdentifier without its tag and length.
const NONE = hex(''), sha512 = oid('608648016503040203'), sha384 = oid('608648016503040202'), sha256 = oid('608648016503040201');
const mlDsa87 = oid('608648016503040313'), mlDsa65 = oid('608648016503040312');
const rsaKey = oid('2a864886f70d010101'), sha256WithRsa = oid('2a864886f70d01010b'), hmac = oid('2a864886f70d0209');
const mine = {digest: sha512, digestParameters: NONE, signature: mlDsa87, signatureParameters: NONE, otherSignature: mlDsa65};
const theirs = {digest: sha256, digestParameters: NULL, signature: rsaKey, signatureParameters: NULL, otherSignature: sha256WithRsa};
const protection = (own, {digest = own.digest, digestParameters = own.digestParameters, signature = own.signature,
  signatureParameters = own.signatureParameters, tag = 0xa1} = {}, ...more) =>
  seq(seq(digest, digestParameters), der(tag, signature, signatureParameters), ...more);
// The content of one attribute, whether it follows the rule, and its name.
const contents = own => [
  ['with-another-digest-algorithm', protection(own, {digest: sha384})],
  ['with-another-signature-algorithm', protection(own, {signature: own.otherSignature})],
  ['with-two-other-algorithms', protection(own, {digest: sha384, signature: own.otherSignature})],
  ['with-a-mac-algorithm', protection(own, {tag: 0xa2, signature: hmac, signatureParameters: NONE})],
  ['with-the-signature-algorithm-as-mac', protection(own, {tag: 0xa2})],
  ['with-the-signature-algorithm-under-a-smaller-tag', protection(own, {tag: 0xa0})],
  ['with-a-mac-algorithm-too', protection(own, {}, der(0xa2, hmac))],
  ['with-the-signature-algorithm-twice', protection(own, {}, der(0xa1, own.signature, own.signatureParameters))],
  ['without-a-signature-algorithm', seq(seq(own.digest, own.digestParameters))],
  ['without-a-digest-algorithm', seq(der(0xa1, own.signature, own.signatureParameters))],
  ['with-the-signature-algorithm-first', seq(der(0xa1, own.signature, own.signatureParameters), seq(own.digest, own.digestParameters))],
  ['with-the-signature-algorithm-in-a-sequence', seq(seq(own.digest, own.digestParameters), der(0xa1, seq(own.signature, own.signatureParameters)))],
  ['without-content', seq()],
  ['in-a-set', der(0x31, seq(own.digest, own.digestParameters), der(0xa1, own.signature, own.signatureParameters))],
  ['with-damaged-content', der(0x30, hex('3005'))],
  ['with-the-digest-algorithm-without-parameters', protection(own, {digestParameters: NONE}), true],
  ['with-the-digest-algorithm-with-null', protection(own, {digestParameters: NULL}), true],
  ['with-the-digest-algorithm-with-an-empty-string', protection(own, {digestParameters: hex('0400')})],
  ['with-the-digest-algorithm-with-two-nulls', protection(own, {digestParameters: hex('05000500')})],
  ['with-the-digest-algorithm-with-a-wrong-null', protection(own, {digestParameters: hex('050100')})],
  // NULL and absent parameters are the same for the digest algorithm only.
  ['with-the-other-parameters-of-the-signature-algorithm',
    protection(own, {signatureParameters: own.signatureParameters.length ? NONE : NULL})],
];
const follows = new Set();
function lists(own) {
  const right = protection(own), wrong = protection(own, {digest: sha384});
  const list = [
    ...changes('signing-time', TIME, time, otherTime).map(entry => [[TIME], ...entry]),
    // No standard gives a rule for this type, 2.999.4.
    ...changes('unknown-type', UNKNOWN, NULL, ONE).map(entry => [[UNKNOWN], ...entry]),
  ];
  const both = [PROTECTION, REGISTERED];
  for (const [name, type] of [['algorithm-protection', PROTECTION], ['registered-algorithm-protection', REGISTERED]]) {
    list.push(...changes(name, type, right, wrong).map(entry => [both, ...entry]));
    for (const [id, value, fits] of contents(own)) {
      list.push([both, name + '-' + id, [attribute(type, value)]]);
      if (fits) follows.add(name + '-' + id);
    }
  }
  const pair = (id, first, second) => list.push([both, 'both-algorithm-protections' + id,
    [attribute(PROTECTION, ...first), attribute(REGISTERED, ...second)]]);
  pair('', [right], [right]);
  follows.add('both-algorithm-protections');
  pair('-with-the-first-wrong', [wrong], [right]);
  pair('-with-the-registered-wrong', [right], [wrong]);
  pair('-with-the-first-without-a-value', [], [right]);
  pair('-with-the-registered-without-a-value', [right], []);
  return list;
}
const twice = id => /-twice(-with-other-values)?$/.test(id) && !/(value|algorithm)-twice$/.test(id);
const wrongCount = id => !id.startsWith('unknown-type') &&
  ['-without-a-value', '-with-the-same-value-twice', '-with-two-values', '-with-a-damaged-value'].some(end => id.endsWith(end));
const wrongContent = id => id.includes('algorithm-protection') && !follows.has(id) &&
  !/-(absent|with-one-value)$/.test(id);
const rule = id => twice(id) ? 'repeated-attribute' : wrongCount(id) ? 'attribute-values' :
  wrongContent(id) ? 'algorithm-protection' : undefined;

const validity = [utcTime('261101000000Z'), utcTime('351201000000Z')];
const authority = newRoot({validity}), signer = newSigner({issuer: authority, serial: '6400', validity});
const cases = lists(mine).map(([types, id, added]) => {
  const {genTime, tokenDerSha256, tokenDerBase64} = issue(operation, '20261130000000Z', '0903', undefined, {signer,
    attributes: list => [...list.filter(raw => !types.includes(typeOf(raw))), ...added]});
  return {id, genTime, tokenDerSha256, tokenDerBase64, expected: rule(id) ?? 'read'};
});

// The bytes with other children of the element at the path, and new outer lengths
function changeAt(raw, [index, ...rest], change) {
  const [node] = elements(raw), children = elements(node.content).map(child => child.raw);
  if (index === undefined) return der(node.tag, ...change(children));
  children[index] = changeAt(children[index], rest, change);
  return der(node.tag, ...children);
}
const SIGNER = [1, 1, 0, 4, 0], SIGNER_DIGEST = [...SIGNER, 2], ATTRIBUTES = [...SIGNER, 3];
// These cases also leave out the NULL of the digest algorithm in SignerInfo.
const signerWithoutParameters = lists(theirs)
  .filter(([, id]) => /^(registered-)?algorithm-protection-with-the-digest-algorithm-with(-null|out-parameters)$/.test(id))
  .map(([types, id, added]) => [types, id + '-and-none-in-the-signer', added, true]);
for (const [, id] of signerWithoutParameters) follows.add(id);
const rsa = [...lists(theirs), ...signerWithoutParameters].map(([types, id, added, noNull]) => {
  const original = noNull ? changeAt(response, SIGNER_DIGEST, ([algorithm]) => [algorithm]) : response;
  const changed = changeAt(original, ATTRIBUTES, list => {
    const at = list.findIndex(raw => types.includes(typeOf(raw)));
    const others = list.filter(raw => !types.includes(typeOf(raw)));
    return [...others.slice(0, at < 0 ? others.length : at), ...added, ...others.slice(at < 0 ? others.length : at)];
  });
  let start = 0, same = 0;
  while (start < response.length && response[start] === changed[start]) start++;
  const most = Math.min(response.length, changed.length) - start;
  while (same < most && response.at(-1 - same) === changed.at(-1 - same)) same++;
  const edits = changed.equals(response) ? [] : [{at: start, remove: response.length - same - start,
    insertHex: changed.subarray(start, changed.length - same).toString('hex')}];
  // With these attributes the response is the stored one, or only its signature is wrong.
  return {id, changes: edits, expected: rule(id) ? 'signed-attributes' : edits.length === 0 ? 'read' : 'signature'};
});

const digest = value => createHash('sha256').update(value).digest('hex');
const vector = {
  scope: 'Synthetic ML-DSA-87 RFC 3161 tokens with a signed attribute that is absent, repeated or has another number of values, or with an algorithm protection attribute that names other algorithms, and changed copies of the response of the case stored-response in rsa-timestamp-response.json. Each ML-DSA-87 token has a valid signature. A test signer issued these tokens and chose every time; no TSA took part.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  rules: {
    'repeated-attribute': 'RFC 5652, section 11.3, for the signing-time attribute; RFC 6211, section 2, for the algorithm protection attribute, under each of its two identifiers; for a type without such a rule it is a rule of this component',
    'attribute-values': 'RFC 5652, section 11.3, and RFC 6211, section 2: the attribute has one value. A value set that does not hold whole DER elements has none.',
    'algorithm-protection': 'RFC 6211, sections 2 and 3.1: the attribute names the digest algorithm and the signature algorithm of SignerInfo, and no MAC algorithm. Absent and NULL parameters of the digest algorithm are the same.',
    'signed-attributes': 'The rule of the RSA response vector, which includes the three rules above',
    signature: 'The rule of the RSA response vector. A changed response fails here if its attributes follow the rules above.',
  },
  // The result that an earlier vector states by the earlier rule. Its bytes do not change.
  superseded: [{vector: 'timestamp-certificate-purpose.json', group: 'rsa',
    id: 'rsa-signing-time-with-a-damaged-length', stated: 'signature', expected: 'signed-attributes'}],
  rootDerBase64: base64(authority.certificate),
  rsaResponseSha256: digest(response),
  cases,
  rsa,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/timestamp-signed-attributes.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
