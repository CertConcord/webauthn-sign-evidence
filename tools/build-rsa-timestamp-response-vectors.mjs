// Builds vectors/rsa-timestamp-response.json from the RSA responses that other vectors hold.
// It uses no private key and makes no signature: each case changes only stored bytes.
import assert from 'node:assert/strict';
import {readFileSync, writeFileSync} from 'node:fs';

const vectors = new URL('../vectors/', import.meta.url);
const load = name => JSON.parse(readFileSync(new URL(name, vectors), 'utf8'));
const stored = load('optional-jws-response.json');
const later = load('later-timestamp.json');
const mismatch = load('optional-jws-valid-imprint-mismatch.json');
const base64 = value => Buffer.from(value, 'base64');
const hex = value => Buffer.from(value, 'hex');
const der = pem => base64(pem.replace(/-----[A-Z ]+-----|\s/g, ''));

function tlv(tag, ...parts) {
  const content = Buffer.concat(parts);
  const size = content.length < 0x80 ? [content.length] :
    content.length < 0x100 ? [0x81, content.length] :
      [0x82, content.length >> 8, content.length & 0xff];
  return Buffer.concat([Buffer.from([tag, ...size]), content]);
}
function split(bytes) {
  const list = [];
  for (let at = 0; at < bytes.length;) {
    const count = bytes[at + 1] < 0x80 ? 0 : bytes[at + 1] & 0x7f;
    const start = at + 2 + count;
    const length = count === 0 ? bytes[at + 1] : bytes.readUIntBE(at + 2, count);
    list.push({tag: bytes[at], raw: bytes.subarray(at, start + length),
      content: bytes.subarray(start, start + length)});
    at = start + length;
  }
  return list;
}
// Replaces the element at a path of child indexes by the elements that change() returns, and
// writes the lengths around it again.
function edit(raw, [index, ...rest], change) {
  const [{tag, content}] = split(raw);
  const children = split(content).map(child => child.raw);
  assert(index < children.length);
  children.splice(index, 1, ...(rest.length === 0 ? [change(children[index])].flat() :
    [edit(children[index], rest, change)]));
  return tlv(tag, ...children);
}
const flip = (bytes, at) => {
  const copy = Buffer.from(bytes);
  copy[at < 0 ? copy.length + at : at] ^= 1;
  return copy;
};

const response = base64(stored.positiveResponseDerBase64);
const request = hex(stored.originalRequestDerHex);
const roots = {root: der(stored.testRootPem), otherRoot: der(stored.otherTestRootPem),
  signer: der(stored.testLeafPem)};
const covered = {jws: Buffer.from(load('optional-jws.json').compactAscii, 'ascii'),
  snapshot: base64(later.frozenOuterSnapshotBase64)};

const STATUS = [0];
const TOKEN = [1];
const SIGNED = [1, 1, 0];
const CERTIFICATES = [...SIGNED, 3];
const SIGNERS = [...SIGNED, 4];
const SIGNER = [...SIGNERS, 0];
const ATTRIBUTES = [...SIGNER, 3];
const IDENTIFIER = [...ATTRIBUTES, 2];
const NULL = hex('0500');
const SHA256 = hex('0609608648016503040201');
const SHA512 = hex('0609608648016503040203');
const V2 = hex('060b2a864886f70d010910022f');
const at = (path, change, from = response) => edit(from, path, change);
const put = (path, value, from) => at(path, () => value, from);
const drop = (path, from) => at(path, () => [], from);
const after = (path, value) => at(path, raw => [raw, value]);
const twice = path => at(path, raw => [raw, raw]);
const integer = bytes => tlv(0x02, hex(bytes));
const status = (value, ...more) => put(STATUS, tlv(0x30, integer(value), ...more));
const withoutToken = value => tlv(0x30, tlv(0x30, integer(value)));
const otherCertificate = der(stored.sameKeyAlternateTestLeafPem);
assert.deepEqual(put([...CERTIFICATES, 0], otherCertificate),
  base64(stored.essCertIdMismatchResponseDerBase64));
assert.deepEqual(status('02'), base64(stored.rejectionWithTokenDerBase64));
assert.deepEqual(withoutToken('00'), hex(stored.grantedWithoutTokenDerHex));

const cases = [];
const add = (id, expected, own = {}) => {
  const all = {response, request, covered: 'jws', root: 'root', ...own};
  cases.push({id, covered: all.covered, root: all.root,
    responseDerBase64: all.response.toString('base64'),
    requestDerBase64: all.request.toString('base64'), expected});
};
const answer = (id, expected, value) => add(id, expected, {response: value});
const asked = (id, expected, value) => add(id, expected, {request: value});

add('stored-response', 'counts');
add('second-token-with-a-nonce', 'counts', {covered: 'snapshot',
  response: base64(later.laterResponseDerBase64), request: base64(later.laterRequestDerBase64)});

// Form of the response
answer('byte-after-the-response', 'response-form', Buffer.concat([response, NULL]));
answer('element-after-the-token', 'response-form', after(TOKEN, NULL));
answer('response-is-a-set', 'response-form', Buffer.concat([hex('31'), response.subarray(1)]));
answer('length-with-a-leading-zero', 'response-form',
  Buffer.concat([hex('308300'), response.subarray(2)]));
answer('indefinite-length', 'response-form',
  Buffer.concat([hex('3080'), split(response)[0].content, hex('0000')]));
answer('empty-status-info', 'response-form', put(STATUS, tlv(0x30)));
answer('status-as-an-enumerated', 'response-form', put(STATUS, hex('30030a0100')));
answer('status-with-a-leading-zero', 'response-form', status('0000'));
answer('status-without-content', 'response-form', status(''));
answer('negative-status-in-two-bytes', 'response-form', status('ffff'));
answer('failure-info-with-a-token', 'response-form', status('00', hex('03020780')));
answer('two-status-texts', 'response-form', status('00', hex('30040c026f6b'), hex('30040c026f6b')));

// Status and token
answer('granted-with-modifications', 'counts', status('01'));
answer('status-text', 'counts', status('00', hex('30040c026f6b')));
answer('rejection-with-a-token', 'status', status('02'));
answer('waiting-with-a-token', 'status', status('03'));
answer('revocation-warning-with-a-token', 'status', status('04'));
answer('revocation-notification-with-a-token', 'status', status('05'));
answer('status-6-with-a-token', 'status', status('06'));
answer('negative-status-with-a-token', 'status', status('ff'));
answer('status-256-with-a-token', 'status', status('0100'));
answer('rejection-without-a-token', 'status', withoutToken('02'));
answer('granted-without-a-token', 'no-token', withoutToken('00'));
answer('granted-with-modifications-without-a-token', 'no-token', withoutToken('01'));

// Form of the token. Nothing here is under the signature.
answer('content-type-is-data', 'token-form', put([1, 0], hex('06092a864886f70d010701')));
answer('element-after-the-signed-data', 'token-form', after(SIGNED, NULL));
answer('encapsulated-type-is-data', 'token-form', put([...SIGNED, 2, 0], hex('06092a864886f70d010701')));
answer('no-certificate', 'token-form', drop(CERTIFICATES));
answer('empty-certificates', 'token-form', put(CERTIFICATES, hex('a000')));
answer('two-certificates', 'token-form', after([...CERTIFICATES, 0], roots.root));
answer('revocation-list-field', 'token-form', after(CERTIFICATES, hex('a100')));
answer('no-signer', 'token-form', put(SIGNERS, hex('3100')));
answer('two-signers', 'token-form', twice(SIGNER));
answer('signer-named-by-its-key-identifier', 'token-form', put([...SIGNER, 1],
  hex('8014efd68bc859a2c17918477679aa43d6d7f300f453')));
answer('no-signed-attributes', 'token-form', drop(ATTRIBUTES));
answer('unsigned-attributes', 'token-form', after([...SIGNER, 5], hex('a100')));

// Algorithms of the signer
answer('digest-without-parameters', 'counts', put([...SIGNER, 2], tlv(0x30, SHA256)));
answer('digest-with-other-parameters', 'signer-algorithm', put([...SIGNER, 2],
  tlv(0x30, SHA256, hex('0400'))));
answer('digest-named-as-sha512', 'signer-algorithm', put([...SIGNER, 2], tlv(0x30, SHA512, NULL)));
answer('signature-named-as-sha256-with-rsa', 'signer-algorithm', put([...SIGNER, 4],
  hex('300d06092a864886f70d01010b0500')));
answer('signature-algorithm-without-parameters', 'signer-algorithm', put([...SIGNER, 4],
  hex('300b06092a864886f70d010101')));

// Certificate and signer name
add('another-root', 'certificate-chain', {root: 'otherRoot'});
add('signer-certificate-as-the-root', 'certificate-chain', {root: 'signer'});
answer('certificate-with-a-changed-signature', 'certificate-chain',
  at([...CERTIFICATES, 0], raw => flip(raw, -1)));
answer('root-in-place-of-the-certificate', 'signer-name', put([...CERTIFICATES, 0], roots.root));
answer('signer-with-another-serial-number', 'signer-name', put([...SIGNER, 1, 1], hex('02022002')));
answer('signer-with-another-issuer', 'signer-name', at([...SIGNER, 1, 0], raw => flip(raw, -1)));

// Signed attributes. These changes also break the signature.
answer('no-content-type-attribute', 'signed-attributes', drop([...ATTRIBUTES, 0]));
answer('content-type-attribute-is-data', 'signed-attributes',
  put([...ATTRIBUTES, 0, 1], hex('310b06092a864886f70d010701')));
answer('no-message-digest-attribute', 'signed-attributes', drop([...ATTRIBUTES, 3]));
answer('attribute-twice', 'signed-attributes', twice([...ATTRIBUTES, 1]));
answer('message-digest-of-other-content', 'message-digest',
  base64(stored.imprintBitflipResponseDerBase64));

// Certificate identifier. Only in the first case is the signature valid.
answer('certificate-exchanged', 'certificate-identifier', put([...CERTIFICATES, 0], otherCertificate));
answer('no-certificate-identifier', 'certificate-identifier', drop(IDENTIFIER));
answer('identifier-of-the-second-version', 'certificate-identifier', put([...IDENTIFIER, 0], V2));
answer('identifier-with-issuer-and-serial-number', 'certificate-identifier',
  at([...IDENTIFIER, 1, 0, 0, 0, 0], raw =>
    [raw, tlv(0x30, tlv(0x30, tlv(0xa4, issuerName())), integer('2001'))]));
answer('two-certificate-identifiers', 'certificate-identifier', twice([...IDENTIFIER, 1, 0, 0, 0]));
answer('identifier-with-a-policy', 'certificate-identifier',
  after([...IDENTIFIER, 1, 0, 0], hex('3000')));
answer('identifier-with-a-changed-hash', 'certificate-identifier',
  at([...IDENTIFIER, 1, 0, 0, 0, 0], raw => flip(raw, -1)));

// Signature
answer('changed-signature', 'signature', at([...SIGNER, 5], raw => flip(raw, -1)));
answer('signature-with-a-leading-zero', 'signature', at([...SIGNER, 5],
  raw => tlv(0x04, hex('00'), split(raw)[0].content)));
answer('changed-signing-time', 'signature', at([...ATTRIBUTES, 1], raw => flip(raw, -2)));

// Covered bytes
answer('token-over-another-jws', 'imprint', base64(mismatch.alternateResponseDerBase64));
add('token-over-the-jws-for-the-snapshot', 'imprint', {covered: 'snapshot'});

// Request
const nonceRequest = hex(stored.nonceRequestDerHex);
const nonceResponse = base64(stored.nonceResponseDerBase64);
const policyRequest = hex(stored.policyRequestDerHex);
const policyResponse = base64(stored.policyResponseDerBase64);
const CERT_REQ = [split(split(request)[0].content).length - 1];
assert.equal(split(split(request)[0].content).at(-1).raw.toString('hex'), '0101ff');
asked('byte-after-the-request', 'request-form', Buffer.concat([request, NULL]));
asked('request-version-2', 'request-form', put([0], integer('02'), request));
asked('request-without-a-certificate-wish', 'request-form', drop(CERT_REQ, request));
asked('request-that-refuses-a-certificate', 'request-form', put(CERT_REQ, hex('010100'), request));
asked('request-with-another-true-value', 'request-form', put(CERT_REQ, hex('010101'), request));
asked('request-with-extensions', 'request-form', at(CERT_REQ, raw => [raw, hex('a000')], request));
asked('request-with-a-nonce-before-the-policy', 'request-form', at([1], raw =>
  [raw, integer('01'), split(split(policyRequest)[0].content)[2].raw], request));
asked('request-over-another-jws', 'request-imprint', hex(mismatch.alternateRequestDerHex));
asked('request-with-the-digest-named-as-sha512', 'request-imprint',
  put([1, 0], tlv(0x30, SHA512, NULL), request));
add('nonce-as-requested', 'counts', {response: nonceResponse, request: nonceRequest});
add('nonce-that-was-not-requested', 'counts', {response: nonceResponse});
add('another-nonce', 'request-nonce', {response: nonceResponse,
  request: hex(stored.nonceMismatchRequestDerHex)});
asked('requested-nonce-is-absent', 'request-nonce', nonceRequest);
add('nonce-without-its-leading-zero', 'request-nonce', {response: nonceResponse,
  request: at([2], raw => {
    const {content} = split(raw)[0];
    assert.equal(content[0], 0);
    return tlv(0x02, content.subarray(1));
  }, nonceRequest)});
add('policy-as-requested', 'counts', {response: policyResponse, request: policyRequest});
add('policy-that-was-not-requested', 'counts', {response: policyResponse});
add('policy-and-nonce-as-requested', 'counts', {response: nonceResponse,
  request: at([1], raw => [raw, split(split(policyRequest)[0].content)[2].raw], nonceRequest)});
add('another-policy', 'request-policy', {response: policyResponse,
  request: hex(stored.policyMismatchRequestDerHex)});

function issuerName() {
  let name;
  at([...SIGNER, 1, 0], raw => (name = raw));
  return name;
}


// Each tag, number of elements and fixed length with a larger and a smaller value. A form names
// a case above and changes its response or request: each change removes bytes at an offset of
// the original and puts others there. The changes include the lengths around the element.
const forms = [];
function form(id, expected, of, member, path, change) {
  const item = cases.find(other => other.id === of);
  const bytes = base64(item[member + 'DerBase64']);
  const around = [];
  let start = 0;
  let node = split(bytes)[0];
  for (const index of path) {
    const children = split(node.content);
    assert(index < children.length, id);
    around.unshift({at: start, tag: node.tag, content: node.content.length,
      header: node.raw.length - node.content.length});
    start += node.raw.length - node.content.length +
      children.slice(0, index).reduce((sum, child) => sum + child.raw.length, 0);
    node = children[index];
  }
  const value = Buffer.concat([change(node.raw)].flat());
  const kept = value.length === node.raw.length ? 1 : node.raw.length;
  const changes = [{at: start, remove: kept, insertHex: value.subarray(0, kept === 1 ? 1 : undefined)
    .toString('hex')}];
  if (kept === 1) assert.deepEqual(value.subarray(1), node.raw.subarray(1), id);
  let added = value.length - node.raw.length;
  for (const {at: offset, tag, content, header} of around) {
    const written = tlv(tag, Buffer.alloc(content + added)).subarray(0, -(content + added));
    if (added !== 0) changes.unshift({at: offset, remove: header, insertHex: written.toString('hex')});
    added += written.length - header;
  }
  forms.push({id, of, in: member, changes, expected});
}
const tagged = value => raw => Buffer.concat([Buffer.from([value]), raw.subarray(1)]);
function tags(name, expected, path, of = 'stored-response', member = 'response') {
  let node = split(base64(cases.find(({id}) => id === of)[member + 'DerBase64']))[0];
  for (const index of path) node = split(node.content)[index];
  form(name + '-tag-larger', expected, of, member, path, tagged(node.tag + 1));
  // 9f would start a tag of more than one byte.
  form(name + '-tag-smaller', expected, of, member, path, tagged(node.tag === 0xa0 ? 0x80 : node.tag - 1));
}
const inResponse = (id, expected, path, change) =>
  form(id, expected, 'stored-response', 'response', path, change);
const inRequest = (id, expected, path, change, of = 'stored-response') =>
  form(id, expected, of, 'request', path, change);
const longer = raw => tlv(raw[0], split(raw)[0].content, hex('00'));
const shorter = raw => tlv(raw[0], split(raw)[0].content.subarray(0, -1));
const both = (use, name, expected, path, ...more) => {
  use(name + '-longer', expected, path, longer, ...more);
  use(name + '-shorter', expected, path, shorter, ...more);
};
const emptied = raw => tlv(raw[0]);
const valueTwice = raw => tlv(raw[0], split(raw)[0].content, split(raw)[0].content);

tags('response', 'response-form', []);
tags('status-info', 'response-form', STATUS);
tags('status', 'response-form', [0, 0]);
tags('status-text', 'response-form', [0, 1], 'status-text');
tags('token', 'response-form', TOKEN);
for (const [name, path] of [['signed-data-type', [1, 0]], ['signed-data-wrapper', [1, 1]],
  ['signed-data', SIGNED], ['signed-data-version', [...SIGNED, 0]],
  ['digest-algorithms', [...SIGNED, 1]], ['encapsulated-content', [...SIGNED, 2]],
  ['encapsulated-type', [...SIGNED, 2, 0]], ['content-wrapper', [...SIGNED, 2, 1]],
  ['content', [...SIGNED, 2, 1, 0]], ['certificates', CERTIFICATES],
  ['certificate', [...CERTIFICATES, 0]], ['signers', SIGNERS], ['signer', SIGNER],
  ['signer-version', [...SIGNER, 0]], ['signer-name', [...SIGNER, 1]],
  ['digest-algorithm', [...SIGNER, 2]], ['signed-attributes', ATTRIBUTES],
  ['signature-algorithm', [...SIGNER, 4]], ['signature', [...SIGNER, 5]]])
  tags(name, 'token-form', path);
for (const [name, path] of [['attribute', []], ['attribute-type', [0]], ['attribute-values', [1]]])
  tags(name, 'signed-attributes', [...ATTRIBUTES, 1, ...path]);
tags('request', 'request-form', [], 'stored-response', 'request');
tags('request-version', 'request-form', [0], 'stored-response', 'request');
tags('request-imprint', 'request-form', [1], 'stored-response', 'request');
tags('request-certificate-wish', 'request-form', CERT_REQ, 'stored-response', 'request');
tags('request-nonce', 'request-form', [2], 'nonce-as-requested', 'request');
tags('request-policy', 'request-form', [2], 'policy-as-requested', 'request');
tags('request-certificate-wish-after-a-nonce', 'request-form', [3], 'nonce-as-requested', 'request');
tags('request-nonce-after-a-policy', 'request-form', [3], 'policy-and-nonce-as-requested', 'request');
tags('request-certificate-wish-after-both', 'request-form', [4], 'policy-and-nonce-as-requested', 'request');

const none = () => [];
const more = raw => [raw, NULL];
inResponse('no-response', 'response-form', [], none);
inResponse('empty-response', 'response-form', [], emptied);
inResponse('token-without-signed-data', 'token-form', [1, 1], none);
inResponse('element-after-the-token-content', 'token-form', [1, 1], more);
inResponse('empty-signed-data-wrapper', 'token-form', SIGNED, none);
inResponse('signed-data-without-signers', 'token-form', SIGNERS, none);
inResponse('element-after-the-signers', 'token-form', SIGNERS, more);
inResponse('no-encapsulated-content', 'token-form', [...SIGNED, 2, 1], none);
inResponse('element-after-the-encapsulated-content', 'token-form', [...SIGNED, 2, 1], more);
inResponse('empty-content-wrapper', 'token-form', [...SIGNED, 2, 1, 0], none);
inResponse('two-contents', 'token-form', [...SIGNED, 2, 1, 0], raw => [raw, raw]);
inResponse('signer-without-a-signature', 'token-form', [...SIGNER, 5], none);
inResponse('attribute-without-values', 'signed-attributes', [...ATTRIBUTES, 1, 1], none);
inResponse('element-after-the-attribute-values', 'signed-attributes', [...ATTRIBUTES, 1, 1], more);
inRequest('no-request', 'request-form', [], none);
inRequest('empty-request', 'request-form', [], emptied);

both(inResponse, 'signed-data-type', 'token-form', [1, 0]);
both(inResponse, 'encapsulated-type', 'token-form', [...SIGNED, 2, 0]);
both(inResponse, 'digest-algorithm-identifier', 'signer-algorithm', [...SIGNER, 2, 0]);
inResponse('element-after-the-digest-parameters', 'signer-algorithm', [...SIGNER, 2, 1], more);
both(inResponse, 'signature-algorithm-identifier', 'signer-algorithm', [...SIGNER, 4, 0]);
inResponse('element-after-the-signature-parameters', 'signer-algorithm', [...SIGNER, 4, 1], more);
inResponse('signer-name-without-a-serial-number', 'signer-name', [...SIGNER, 1, 1], none);
inResponse('element-after-the-serial-number', 'signer-name', [...SIGNER, 1, 1], more);
both(inResponse, 'signer-serial-number', 'signer-name', [...SIGNER, 1, 1]);
inResponse('no-content-type-value', 'signed-attributes', [...ATTRIBUTES, 0, 1], emptied);
inResponse('two-content-type-values', 'signed-attributes', [...ATTRIBUTES, 0, 1], valueTwice);
both(inResponse, 'content-type-value', 'signed-attributes', [...ATTRIBUTES, 0, 1, 0]);
inResponse('no-message-digest-value', 'message-digest', [...ATTRIBUTES, 3, 1], emptied);
inResponse('two-message-digest-values', 'message-digest', [...ATTRIBUTES, 3, 1], valueTwice);
both(inResponse, 'message-digest', 'message-digest', [...ATTRIBUTES, 3, 1, 0]);
inResponse('no-identifier-value', 'certificate-identifier', [...IDENTIFIER, 1], emptied);
inResponse('two-identifier-values', 'certificate-identifier', [...IDENTIFIER, 1], valueTwice);
both(inResponse, 'identifier-hash', 'certificate-identifier', [...IDENTIFIER, 1, 0, 0, 0, 0]);
inResponse('signature-one-byte-short', 'signature', [...SIGNER, 5], shorter);
both(inRequest, 'request-version', 'request-form', [0]);
both(inRequest, 'request-certificate-wish', 'request-form', CERT_REQ);
both(inRequest, 'request-digest', 'request-imprint', [1, 1]);
inRequest('request-digest-without-parameters', 'request-imprint', [1, 0, 1], none);
inRequest('element-after-the-request-digest', 'request-imprint', [1, 1], more);
both(inRequest, 'requested-nonce', 'request-nonce', [2], 'nonce-as-requested');
both(inRequest, 'requested-policy', 'request-policy', [2], 'policy-as-requested');

assert.equal(new Set([...cases, ...forms].map(({id}) => id)).size, cases.length + forms.length);
const vector = {
  scope: 'What an example caller requires of an RSA timestamp response before the token in it counts. Every response is a stored synthetic one or a changed copy, and a test signer made the stored ones; no TSA took part. No signature was made for this vector, so no case has a valid signature over content or attributes of a wrong form.',
  issuedByTsa: false,
  signaturesMadeForThisVector: false,
  rules: {
    'response-form': 'The response is one DER element: a status, at most one status text, and at most one token.',
    status: 'The status is 0 or 1.',
    'no-token': 'A response with the status 0 or 1 holds a token.',
    'token-form': 'The token is signed data over a TSTInfo with one certificate and one signer, who is named by issuer and serial number and has signed attributes and no unsigned ones.',
    'signer-algorithm': 'The digest algorithm of the signer is SHA-256, and its signature algorithm is rsaEncryption with NULL parameters.',
    'certificate-chain': 'The root of the caller is a CA certificate and issued the certificate in the token. Both keys are RSA keys.',
    'signer-name': 'The signer has the issuer and the serial number of the certificate.',
    'signed-attributes': 'No attribute type occurs twice, the content type is TSTInfo, and there is one message digest.',
    'message-digest': 'The message digest is the SHA-256 value of the TSTInfo.',
    'certificate-identifier': 'The signed attributes hold one certificate identifier of the first version, which holds only the SHA-1 value of the certificate.',
    signature: 'The RSA signature over the signed attributes is valid under the key of the certificate.',
    imprint: 'The token holds the SHA-256 value of the covered bytes.',
    'request-form': 'The request is one DER element of version 1 that asks for the certificate and has no extensions.',
    'request-imprint': 'The request holds the imprint of the token.',
    'request-nonce': 'If the request holds a nonce, the token holds the same one.',
    'request-policy': 'If the request names a policy, the token holds the same one.',
  },
  coveredBase64: Object.fromEntries(Object.entries(covered).map(([name, value]) =>
    [name, value.toString('base64')])),
  rootsDerBase64: Object.fromEntries(Object.entries(roots).map(([name, value]) =>
    [name, value.toString('base64')])),
  cases,
  forms,
};
for (const {id, expected} of [...cases, ...forms]) assert(expected === 'counts' || vector.rules[expected], id);
for (const rule of Object.keys(vector.rules)) assert(cases.some(({expected}) => expected === rule), rule);
writeFileSync(process.argv[2] ?? new URL('rsa-timestamp-response.json', vectors),
  JSON.stringify(vector, null, 2) + '\n');
