// Shared by the tests that read the RSA timestamp responses.
import {X509Certificate, createHash, createPublicKey, verify} from 'node:crypto';
import {certificateForm, checkAlgorithmProtection, checkDigestIdentifiers, checkPurpose, checkValueCounts, elements,
  inOrder, integer, objectIdentifier, timeMicros} from './fixed-timestamp-token.mjs';

const digest = (algorithm, value) => createHash(algorithm).update(value).digest('hex');
const rawHex = node => node.raw.toString('hex');
const SIGNED_DATA = '06092a864886f70d010702';
const TST_INFO = '060b2a864886f70d0109100104';
const SHA256 = '0609608648016503040201';
const RSA = '300d06092a864886f70d0101010500';
const CONTENT_TYPE = '06092a864886f70d010903';
const MESSAGE_DIGEST = '06092a864886f70d010904';
const SIGNING_CERTIFICATE = '060b2a864886f70d010910020c';
const SIGNING_CERTIFICATE_V2 = '060b2a864886f70d010910022f';

function must(condition, rule) {
  if (!condition) throw new Error(rule);
}

function attempt(rule, read) {
  try {
    return read();
  } catch {
    throw new Error(rule);
  }
}

// The elements in the bytes, which must have these tags. A tag in brackets is optional, and
// its element is undefined if it is absent.
function fields(bytes, rule, ...tags) {
  const list = attempt(rule, () => elements(bytes));
  const found = tags.map(tag => {
    const [wanted] = [tag].flat();
    if (list[0]?.tag === wanted) return list.shift();
    must(Array.isArray(tag), rule);
    return undefined;
  });
  must(list.length === 0, rule);
  return found;
}

// An authority key identifier names the key of the issuer. If the certificate has one and the
// root has a subject key identifier, the two must be the same.
export const sameKeyIdentifier = ({authorityKey}, {subjectKey}) =>
  !authorityKey || !subjectKey || authorityKey.equals(subjectKey);

// The certificate, which the root has issued, and the validity periods of the two. Both must have
// the form that the draft gives.
function issued(certificate, root) {
  const [signerForm, rootForm] =
    [certificate, root].map(bytes => certificateForm(bytes, {rsa: true}));
  must(rootForm.signsCertificates && signerForm.issuer.equals(rootForm.subject) &&
    sameKeyIdentifier(signerForm, rootForm));
  const key = createPublicKey({key: rootForm.publicKey, format: 'der', type: 'spki'});
  must(verify('sha256', signerForm.signed, key, signerForm.signature));
  return {signer: new X509Certificate(certificate), validity: [signerForm.validity, rootForm.validity]};
}

// Reads the TSTInfo of an RSA token over the covered bytes. The subject is that of the certificate
// of its signer, as DER. A test can call it without a signature.
export function readRsaTstInfo(bytes, covered, subject) {
  const [tstInfo] = fields(bytes, 'token-form', 0x30);
  const [version, policy, imprint, serialNumber, genTime, accuracy, ordering, nonce, tsa] =
    fields(tstInfo.content, 'token-form', 0x02, 0x06, 0x30, 0x02, 0x18, 0x30, 0x01, [0x02], 0xa0);
  // RFC 3161 section 2.4.2 defines only version 1.
  must(rawHex(version) === '020101', 'token-form');
  must(rawHex(accuracy) === '3003020101', 'token-form');
  attempt('token-form', () => {
    objectIdentifier(policy);
    integer(serialNumber);
    if (nonce) integer(nonce);
  });
  // DER writes TRUE as ff and leaves out the default, which is FALSE.
  must(rawHex(ordering) === '0101ff', 'token-form');
  const micros = attempt('token-form', () => timeMicros(genTime.content.toString('latin1')));
  must(rawHex(imprint) === `3031300d${SHA256}05000420` + digest('sha256', covered), 'imprint');
  // The form of the certificate allows no subjectAltName, so the subject is its only subject name.
  const [name] = fields(tsa.content, 'tsa-name', 0xa4);
  must(name.content.equals(subject), 'tsa-name');
  return {policy, imprint, nonce, micros};
}

// Reads one of the stored RSA responses, or a changed copy, by the rules in the draft. An
// error has the name of the first rule that fails. The root is the DER bytes of the certificate
// that the caller has configured, so that also bytes after it are seen. This is no general RFC
// 3161 verifier: it returns the certificate of the signer and the validity periods of this
// certificate and of the root, but compares no time with them and does not read a revocation.
// The caller compares them with withinValidity, as for an ML-DSA-87 token.
export function readRsaResponse({response, request, covered, root}) {
  const [reply] = fields(response, 'response-form', 0x30);
  const [info, token] = fields(reply.content, 'response-form', 0x30, [0x30]);
  const [status] = fields(info.content, 'response-form', 0x02, [0x30]);
  const value = attempt('response-form', () => integer(status));
  must(value === 0n || value === 1n, 'status');
  must(token, 'no-token');

  const [type, wrapped] = fields(token.content, 'token-form', 0x06, 0xa0);
  must(rawHex(type) === SIGNED_DATA, 'token-form');
  const [signed] = fields(wrapped.content, 'token-form', 0x30);
  const [dataVersion, digestAlgorithms, encapsulated, certificates, signers] =
    fields(signed.content, 'token-form', 0x02, 0x31, 0x30, 0xa0, 0x31);
  // RFC 5652 section 5.1: 3 for content that is not id-data
  must(rawHex(dataVersion) === '020103', 'token-form');
  attempt('token-form', () => checkDigestIdentifiers(digestAlgorithms.content));
  const [contentType, content] = fields(encapsulated.content, 'token-form', 0x06, 0xa0);
  must(rawHex(contentType) === TST_INFO, 'token-form');
  const [{content: signedContent}] = fields(content.content, 'token-form', 0x04);
  const [certificate] = fields(certificates.content, 'token-form', 0x30);
  // The signed fields of the certificate, from the serial number to the public key and on.
  const signedFields = attempt('token-form',
    () => elements(elements(certificate.content)[0].content));
  if (signedFields[0]?.tag === 0xa0) signedFields.shift();
  must(signedFields.length >= 6, 'token-form');
  const [signerInfo] = fields(signers.content, 'token-form', 0x30);
  const [signerVersion, name, digestAlgorithm, attributes, signatureAlgorithm, signature] =
    fields(signerInfo.content, 'token-form', 0x02, 0x30, 0x30, 0xa0, 0x30, 0x04);
  // RFC 5652 section 5.3: 1 for a signer named by issuer and serial number
  must(rawHex(signerVersion) === '020101', 'token-form');

  must([`300d${SHA256}0500`, `300b${SHA256}`].includes(rawHex(digestAlgorithm)),
    'signer-algorithm');
  must(rawHex(signatureAlgorithm) === RSA, 'signer-algorithm');

  const [serialNumber, , issuer, , subject] = signedFields;
  must(name.content.equals(Buffer.concat([issuer.raw, serialNumber.raw])), 'signer-name');
  // Before the chain, so that changed copies of the stored certificate can test this rule.
  attempt('certificate-purpose',
    () => checkPurpose(Buffer.concat(signedFields.slice(6).map(node => node.raw)), {rsa: true}));
  const {signer, validity} = attempt('certificate-chain', () => issued(certificate.raw, root));

  const list = attempt('signed-attributes', () => elements(attributes.content)).map(node => {
    const [attribute] = fields(node.raw, 'signed-attributes', 0x30);
    const pair = fields(attribute.content, 'signed-attributes', 0x06, 0x31);
    attempt('signed-attributes', () => objectIdentifier(pair[0]));
    return pair;
  });
  const values = new Map(list.map(([key, set]) => [rawHex(key), set.content.toString('hex')]));
  must(values.size === list.length, 'signed-attributes');
  must(values.get(CONTENT_TYPE) === TST_INFO, 'signed-attributes');
  must(values.has(MESSAGE_DIGEST), 'signed-attributes');
  attempt('signed-attributes', () => {
    const contents = new Map(list.map(([key, set]) => [rawHex(key), set.content]));
    checkValueCounts(contents);
    checkAlgorithmProtection(contents, digestAlgorithm, signatureAlgorithm);
  });
  must(values.get(MESSAGE_DIGEST) === '0420' + digest('sha256', signedContent), 'message-digest');
  // SigningCertificate with one ESSCertID that holds only the SHA-1 value (RFC 2634). The
  // value names the certificate; it is no evidence for it.
  must(!values.has(SIGNING_CERTIFICATE_V2) &&
    values.get(SIGNING_CERTIFICATE) === '301a301830160414' + digest('sha1', certificate.raw),
    'certificate-identifier');
  // Before the signature, so that changed copies of a stored response can test this rule.
  must(inOrder(elements(attributes.content)), 'attribute-order');
  for (const [, set] of list)
    must(attempt('attribute-order', () => inOrder(elements(set.content))), 'attribute-order');
  // RFC 5652 section 5.4: the signed bytes carry the SET OF tag, not [0].
  const signedBytes = Buffer.from(attributes.raw);
  signedBytes[0] = 0x31;
  must(verify('sha256', signedBytes, signer.publicKey, signature.content), 'signature');

  const {policy, imprint, nonce, micros} = readRsaTstInfo(signedContent, covered, subject.raw);

  const [asked] = fields(request, 'request-form', 0x30);
  const [version, askedImprint, askedPolicy, askedNonce, certReq] =
    fields(asked.content, 'request-form', 0x02, 0x30, [0x06], [0x02], 0x01);
  must(rawHex(version) === '020101' && rawHex(certReq) === '0101ff', 'request-form');
  must(askedImprint.raw.equals(imprint.raw), 'request-imprint');
  must(!askedNonce || nonce && askedNonce.raw.equals(nonce.raw), 'request-nonce');
  must(!askedPolicy || askedPolicy.raw.equals(policy.raw), 'request-policy');
  return {signer, signature: signature.content,
    genTimeMicros: micros, accuracyMicros: 1000000n, latest: micros + 1000000n, validity};
}
