// Builds vectors/timestamp-token-not-read.json: chains with a token that the test reader does not
// read, and with tokens near that. Test signers issue the tokens with ML-DSA keys in memory that
// are never written, so a rebuild yields new tokens. An optional argument names another output file.
import {createHash, generateKeyPairSync, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {elements} from '../reference/fixed-timestamp-token.mjs';
import {digest, hex, oid, octets, utcTime} from './synthetic-timestamp.mjs';

const operation = readFileSync(new URL('../vectors/operation-evidence.json', import.meta.url));

function der(tag, ...parts) {
  const content = Buffer.concat(parts);
  if (content.length < 0x80) return Buffer.concat([Buffer.from([tag, content.length]), content]);
  const size = content.length.toString(16);
  const length = hex(size.length % 2 ? '0' + size : size);
  return Buffer.concat([Buffer.from([tag, 0x80 | length.length]), length, content]);
}
const seq = (...parts) => der(0x30, ...parts);
const int = value => der(0x02, hex(value));
const TRUE = hex('0101ff');
const NULL = hex('0500');
const contentOf = bytes => elements(bytes)[0].content;
const partsOf = bytes => elements(contentOf(bytes)).map(node => node.raw);

const hashes = {
  sha512: [seq(oid('608648016503040203')), value => createHash('sha512').update(value).digest()],
  sha3: [seq(oid('60864801650304020a')), value => createHash('sha3-512').update(value).digest()],
  shake256: [seq(oid('60864801650304020c')),
    value => createHash('shake256', {outputLength: 64}).update(value).digest()],
  sha256: [seq(oid('608648016503040201')), value => createHash('sha256').update(value).digest()],
};
const signing = {44: seq(oid('608648016503040311')), 65: seq(oid('608648016503040312')),
  87: seq(oid('608648016503040313'))};
const keys = {};
const keyOf = (name, size = 87) => keys[name + size] ??= generateKeyPairSync('ml-dsa-' + size);

// Names and certificates
const commonName = (tag, value) => seq(der(0x31, seq(oid('550403'), der(tag, value))));
const plainName = value => commonName(0x0c, Buffer.from(value));
const rootName = plainName('CertConcord synthetic ML-DSA-87 test root');
const signerName = 'CertConcord synthetic timestamp signer';
const wide = bytes => Buffer.concat([...signerName].map(letter =>
  Buffer.concat([Buffer.alloc(bytes - 1), Buffer.from(letter)])));
const extension = (id, value, critical = true) =>
  seq(oid(id), ...(critical ? [TRUE] : []), octets(value));
const keyIdentifier = critical => extension('551d0e', octets(hex('0102030405060708')), critical);
const early = [utcTime('261130000000Z'), utcTime('271201000000Z')];
const late = [utcTime('270601000000Z'), utcTime('290601000000Z')];

function certificate({subject, key, issuerKey, serial, validity, extensions}) {
  const fields = seq(der(0xa0, int('02')), int(serial), signing[87], rootName, seq(...validity),
    subject, key.publicKey.export({type: 'spki', format: 'der'}), der(0xa3, seq(...extensions)));
  return seq(fields, signing[87],
    der(0x03, Buffer.from([0]), sign(null, fields, issuerKey.privateKey)));
}
const rootOf = (name, validity = early, more = []) => certificate({subject: rootName,
  key: keyOf(name), issuerKey: keyOf(name), serial: '01', validity, extensions:
    [extension('551d13', seq(TRUE)), extension('551d0f', der(0x03, hex('0204'))), ...more]});
const roots = {first: rootOf('first'), second: rootOf('second', late),
  withKeyIdentifier: rootOf('first', early, [keyIdentifier(false)])};
function signerOf({root = 'first', size = 87, validity = early, serial = '02', more = [],
  subject = plainName(signerName)} = {}) {
  const key = keyOf('signer', size);
  return {key, serial, size, certificate: certificate({subject, key, issuerKey: keyOf(root),
    serial, validity, extensions: [extension('551d13', seq()),
      extension('551d0f', der(0x03, hex('0780'))),
      extension('551d25', seq(oid('2b06010505070308'))), ...more]})};
}
const usual = signerOf();
const laterSigner = signerOf({root: 'second', validity: late, serial: '03'});

// One token. info, attributes, signerInfo and data change the parts of TSTInfo, the signed
// attributes by name, the SignerInfo and the SignedData. The first two are signed.
let number = 0xd001;
function issue({covered = operation, genTime = '20261201000000Z', signer = usual, hash = 'sha512',
  info = list => list, attributes = list => list, signerInfo = list => list,
  data = list => list, algorithm = signing[signer.size]} = {}) {
  const [digestAlgorithm, hashed] = hashes[hash];
  const content = seq(...info([int('01'), oid('883701'),
    seq(hashes.sha512[0], octets(hashes.sha512[1](covered))),
    int((number++).toString(16).padStart(6, '0')), der(0x18, Buffer.from(genTime)),
    hex('3003020101'), int('5a17c3')]));
  const issuerSerial = seq(seq(der(0xa4, rootName)), int(signer.serial));
  const values = attributes({
    '2a864886f70d010903': oid('2a864886f70d0109100104'),
    '2a864886f70d010904': octets(hashed(content)),
    '2a864886f70d010934': seq(digestAlgorithm, der(0xa1, contentOf(algorithm))),
    '2a864886f70d010910022f':
      seq(seq(seq(octets(hex(digest('sha256', signer.certificate))), issuerSerial))),
  }, {signer, issuerSerial});
  const signed = der(0x31, ...Object.entries(values)
    .map(([id, value]) => seq(oid(id), der(0x31, value))).sort(Buffer.compare));
  const field = Buffer.from(signed);
  field[0] = 0xa0;
  const signature = sign(null, signed, signer.key.privateKey);
  const signerPart = seq(...signerInfo([int('01'), seq(rootName, int(signer.serial)),
    digestAlgorithm, field, algorithm, octets(signature)]));
  return seq(oid('2a864886f70d010702'), der(0xa0, seq(...data([int('03'),
    der(0x31, digestAlgorithm), seq(oid('2a864886f70d0109100104'), der(0xa0, octets(content))),
    der(0xa0, signer.certificate), der(0x31, signerPart)]))));
}
const V2 = '2a864886f70d010910022f';
const V1 = '2a864886f70d010910020c';
const identifiers = make => issue({attributes: (values, input) => {
  const usualIdentifier = partsOf(partsOf(values[V2])[0])[0];
  return {...values, [V2]: make(usualIdentifier, input)};
}});
const firstVersion = ({signer, issuerSerial}) =>
  seq(seq(seq(octets(hex(digest('sha1', signer.certificate))), issuerSerial)));
const plainExtension = seq(oid('883702'), octets(NULL));
const criticalExtension = seq(oid('883703'), TRUE, octets(NULL));
const withoutNonce = list => list.slice(0, -1);
const withTsa = list => [...list, der(0xa0, der(0xa4, plainName(signerName)))];
const withCrls = list => [...list.slice(0, 4), der(0xa1), list[4]];
const byKeyIdentifier = version => list => [int(version), der(0x80, hex('0102030405060708')), ...list.slice(2)];
const falseSignature = list => [...list.slice(0, 5), octets(contentOf(list[5]).map((byte, at) => at ? byte : byte ^ 1))];
const imprintOf = (algorithm, value) => list => list.with(2, seq(algorithm, octets(value)));
const second = (list, make) => [...list.slice(0, 4), der(0x31, ...[contentOf(list[4]), make].sort(Buffer.compare))];

const plain = issue();
const indefinite = Buffer.concat([hex('3080'), contentOf(plain), hex('0000')]);
const anotherName = list => list.with(1, seq(rootName, int('7f')));
const signerInfoOf = token => contentOf(partsOf(contentOf(partsOf(token)[1]))[4]);
const sameSignerTwice = issue({data: list => second(list, signerInfoOf(issue({signerInfo: anotherName})))});

const recordOf = (token, root) => Buffer.from(JSON.stringify({format: 'synthetic-token-renewal-record-v1',
  tokenDerBase64: token.toString('base64'), rootCertificateDerBase64: roots[root].toString('base64')}));
const other = Buffer.from('other bytes');

const tokens = {}, records = {}, cases = [];
const DAY = '2026-12-15T00:00:00Z', LATER = '2028-06-01T00:00:00Z';
// A case of one token. limit is the name of the limit, or undefined if there is none.
function single(id, limit, token, root = 'first') {
  tokens[id] = token;
  cases.push({id, expected: 'token-not-verified', unread: limit !== undefined, ...(limit && {limit}),
    validationTime: DAY, trusted: [root], root, chain: [{token: id}]});
}
const info = change => issue({info: change});

single('unsigned-attributes', 'unsigned-attributes',
  issue({signerInfo: list => [...list, der(0xa1, seq(oid('883704'), der(0x31, NULL)))]}));
single('signer-digest-shake256', 'digest-algorithm', issue({hash: 'shake256'}));
single('signature-algorithm-ml-dsa-44', 'signature-algorithm', issue({signer: signerOf({size: 44})}));
single('signature-algorithm-ml-dsa-65', 'signature-algorithm', issue({signer: signerOf({size: 65})}));
single('two-certificate-identifiers', 'more-certificate-identifiers', identifiers(one =>
  seq(seq(one, seq(octets(hex(digest('sha256', roots.first))))))));
single('policies-in-the-certificate-identifier', 'more-certificate-identifiers',
  identifiers(one => seq(seq(one), seq(seq(oid('883701'))))));
single('certificate-identifier-with-sha-512', 'certificate-identifier-hash',
  identifiers((one, {signer, issuerSerial}) =>
    seq(seq(seq(hashes.sha512[0], octets(hashes.sha512[1](signer.certificate)), issuerSerial)))));
single('first-version-of-the-certificate-identifier-too', 'signing-certificate-v1',
  issue({attributes: (values, input) => ({...values, [V1]: firstVersion(input)})}));
single('only-the-first-version-of-the-certificate-identifier', 'signing-certificate-v1',
  issue({attributes: ({[V2]: left, ...values}, input) => ({...values, [V1]: firstVersion(input)})}));
single('signer-with-a-subject-key-identifier', 'certificate-extension',
  issue({signer: signerOf({more: [keyIdentifier(false)]})}));
single('root-with-a-subject-key-identifier', 'certificate-extension', issue(), 'withKeyIdentifier');
for (const [name, tag, value] of [['a-teletex', 0x14, Buffer.from(signerName)],
  ['a-universal', 0x1c, wide(4)], ['a-bmp', 0x1e, wide(2)]])
  single(`signer-subject-in-${name}-string`, 'certificate-name-string',
    issue({signer: signerOf({subject: commonName(tag, value)})}));
single('ordering-true', 'ordering', info(list => [...list.slice(0, 6), TRUE, list[6]]));

single('extension-with-critical-true-after-one-without', undefined,
  info(list => [...list, der(0xa1, plainExtension, criticalExtension)]));
single('extensions-field-critical', undefined, info(list => [...list, der(0xa1, criticalExtension)]));
single('ordering-false', undefined, info(list => [...list.slice(0, 6), hex('010100'), list[6]]));
single('imprint-with-sha3-512-of-63-bytes', undefined,
  info(imprintOf(hashes.sha3[0], hashes.sha3[1](operation).subarray(1))));
single('imprint-with-an-unknown-algorithm', undefined,
  info(imprintOf(seq(oid('883705')), hashes.sha512[1](operation))));
single('two-signer-infos-of-two-signers', undefined, sameSignerTwice);
single('no-signer-info', undefined, issue({data: list => list.with(4, der(0x31))}));
single('signer-by-key-identifier-with-version-1', undefined, issue({signerInfo: byKeyIdentifier('01')}));
single('signer-digest-sha-256', undefined, issue({hash: 'sha256'}));
single('signature-algorithm-ml-dsa-44-with-null', undefined, issue({signer: signerOf({size: 44}),
  signerInfo: list => list.with(4, seq(contentOf(signing[44]), NULL))}));
single('signature-algorithm-rsa', undefined,
  issue({signerInfo: list => list.with(4, seq(oid('2a864886f70d010101'), NULL))}));
single('certificate-identifier-with-the-default-sha-256-written', undefined,
  identifiers(one => seq(seq(seq(hashes.sha256[0], contentOf(one))))));
single('signer-with-a-critical-subject-key-identifier', undefined,
  issue({signer: signerOf({more: [keyIdentifier(true)]})}));
single('signer-subject-in-an-ia5-string', undefined,
  issue({signer: signerOf({subject: commonName(0x16, Buffer.from(signerName))})}));
single('no-signed-attributes', undefined, issue({signerInfo: list => list.toSpliced(3, 1)}));
single('attribute-certificate-beside-the-certificate', undefined,
  issue({data: list => list.with(3, der(0xa0, contentOf(list[3]), der(0xa2)))}));
single('last-byte-missing', undefined, plain.subarray(0, -1));
single('empty-token', undefined, Buffer.alloc(0));
single('indefinite-length', undefined, indefinite);

single('false-signature', undefined, issue({signerInfo: falseSignature}));
single('false-signature-without-nonce', undefined, issue({info: withoutNonce, signerInfo: falseSignature}));
single('false-signature-with-tsa', undefined, issue({info: withTsa, signerInfo: falseSignature}));
single('false-signature-with-crls', 'crls', issue({data: withCrls, signerInfo: falseSignature}));
single('false-signature-by-key-identifier', 'signer-key-identifier',
  issue({signerInfo: list => byKeyIdentifier('03')(falseSignature(list))}));
single('other-covered-bytes', undefined, issue({covered: other}));
single('other-covered-bytes-without-nonce', 'no-nonce', issue({covered: other, info: withoutNonce}));
single('other-covered-bytes-with-sha3-512-imprint', 'imprint-algorithm',
  info(imprintOf(hashes.sha3[0], hashes.sha3[1](other))));
single('crls-in-a-token-with-a-wrong-version-of-signed-data', 'crls',
  issue({data: list => withCrls(list).with(0, int('01'))}));

// Forms that a standard allows, or that are near one
const without = (list, at) => list.toSpliced(at, 1);
const unsigned = list => [...list, der(0xa1, seq(oid('883704'), der(0x31, NULL)))];
const sameSigners = change => list => {
  const one = partsOf(contentOf(list[4]));
  return second(list, seq(...change(one)));
};
const rootBeside = list => list.with(3, der(0xa0, contentOf(list[3]), roots.first));
const all = (...changes) => list => changes.reduce((value, change) => change(value), list);
const signerVersion = list => list.with(0, int('03'));
const keyExtension = signerOf({more: [keyIdentifier(false)]});
const sha512Identifier = ({signer, issuerSerial}) =>
  seq(seq(seq(hashes.sha512[0], octets(hashes.sha512[1](signer.certificate)), issuerSerial)));
const identifierHash = (values, input) => ({...values, [V2]: sha512Identifier(input)});
const wrongDigest = values => ({...values, '2a864886f70d010904': octets(Buffer.alloc(64))});
const wrongProtection = values => ({...values,
  '2a864886f70d010934': seq(hashes.sha256[0], der(0xa1, contentOf(signing[87])))});

single('crls-without-certificates', 'no-certificates', issue({data: list => withCrls(list).toSpliced(3, 1)}));
single('empty-certificates-field', 'no-certificates', issue({data: list => list.with(3, der(0xa0))}));
single('key-identifier-with-unsigned-attributes', 'signer-key-identifier',
  issue({signerInfo: all(byKeyIdentifier('03'), unsigned)}));
single('key-identifier-without-signed-attributes', undefined,
  issue({signerInfo: list => without(byKeyIdentifier('03')(list), 3)}));
single('unsigned-attributes-without-signed-attributes', undefined,
  issue({signerInfo: list => unsigned(without(list, 3))}));
single('extensions-field-empty', undefined, info(list => [...list, der(0xa1)]));
single('extensions-field-before-tsa', undefined, info(list => withTsa([...list, der(0xa1, plainExtension)])));
single('no-certificate-identifier', undefined, issue({attributes: ({[V2]: left, ...values}) => values}));
single('empty-list-of-certificate-identifiers', undefined, identifiers(() => seq(seq())));
single('certificate-identifier-beside-an-integer', undefined, identifiers(one => seq(seq(one, int('01')))));
single('policies-that-are-no-sequence', undefined, identifiers(one => seq(seq(one), int('01'))));
single('certificate-identifier-with-an-algorithm-and-no-hash', undefined,
  identifiers((one, {issuerSerial}) => seq(seq(seq(hashes.sha512[0], issuerSerial)))));
single('certificate-identifier-with-an-algorithm-that-is-no-identifier', undefined,
  identifiers((one, {signer}) => seq(seq(seq(seq(int('01')), octets(hashes.sha512[1](signer.certificate)))))));

// Two checks fail, and the first one gives the result
single('signed-data-version-and-two-signer-infos', undefined,
  issue({data: list => sameSigners(one => one)(list).with(0, int('01'))}));
single('two-certificates-and-two-signer-infos', 'more-certificates',
  issue({data: all(rootBeside, sameSigners(one => one))}));
single('two-signer-infos-and-unsigned-attributes', 'more-signer-infos',
  issue({signerInfo: unsigned, data: sameSigners(one => one)}));
single('unsigned-attributes-and-signer-version', 'unsigned-attributes',
  issue({signerInfo: all(unsigned, signerVersion)}));
single('signer-version-and-digest-shake256', undefined, issue({hash: 'shake256', signerInfo: signerVersion}));
single('signer-version-and-certificate-extension', undefined,
  issue({signer: keyExtension, signerInfo: signerVersion}));
single('digest-shake256-and-critical-certificate-extension', 'digest-algorithm',
  issue({hash: 'shake256', signer: signerOf({more: [keyIdentifier(true)]})}));
single('critical-extension-of-the-signer-and-extension-of-the-root', undefined,
  issue({signer: signerOf({more: [keyIdentifier(true)]})}), 'withKeyIdentifier');
single('certificate-extension-and-another-issuer', 'certificate-extension',
  issue({signer: signerOf({root: 'second', more: [keyIdentifier(false)]})}));
single('another-issuer-and-certificate-identifier-hash', undefined,
  issue({signer: signerOf({root: 'second'}), attributes: identifierHash}));
single('certificate-extension-and-message-digest', 'certificate-extension',
  issue({signer: keyExtension, attributes: wrongDigest}));
single('message-digest-and-certificate-identifier-hash', undefined,
  issue({attributes: (values, input) => wrongDigest(identifierHash(values, input))}));
single('certificate-identifier-hash-and-algorithm-protection', 'certificate-identifier-hash',
  issue({attributes: (values, input) => wrongProtection(identifierHash(values, input))}));
single('certificate-identifier-hash-and-false-signature', 'certificate-identifier-hash',
  issue({attributes: identifierHash, signerInfo: falseSignature}));
const infoVersion = list => list.with(0, int('02'));
const sha3Imprint = imprintOf(hashes.sha3[0], hashes.sha3[1](operation));
single('no-nonce-and-tst-info-version', 'no-nonce', info(all(infoVersion, withoutNonce)));
single('tst-info-version-and-imprint-algorithm', undefined, info(all(infoVersion, sha3Imprint)));
single('policy-encoding-and-imprint-algorithm', undefined, info(all(sha3Imprint, list => list.with(1, oid('88378001')))));
single('imprint-algorithm-and-gen-time', 'imprint-algorithm',
  issue({genTime: '20261301000000Z', info: sha3Imprint}));

// Chains of two tokens
const firstTokens = {readable: plain, notRead: info(withoutNonce), notVerified: issue({signerInfo: falseSignature}),
  tooLate: issue({genTime: '20261202000000Z'})};
Object.assign(tokens, firstTokens);
for (const name of Object.keys(firstTokens)) {
  records[name] = recordOf(firstTokens[name], 'first');
  for (const [kind, change] of [['readable', list => list], ['notRead', withoutNonce]])
    tokens[`${kind}After:${name}`] = issue({covered: records[name], genTime: '20271101000000Z',
      signer: laterSigner, info: change});
}
const pair = (id, expected, limit, first, kind, change = {}) => cases.push({id, expected,
  unread: limit !== undefined, ...(limit && {limit}), validationTime: LATER, trusted: ['first', 'second'],
  root: 'second', chain: [{token: first}, {token: `${kind}After:${first}`, record: first}], ...change});
pair('second-token-not-read', 'token-not-verified', 'no-nonce', 'readable', 'notRead');
pair('first-token-not-read', 'token-not-verified', 'no-nonce', 'notRead', 'readable');
pair('first-token-false-second-not-read', 'token-not-verified', undefined, 'notVerified', 'notRead');
pair('first-token-after-the-deadline-second-not-read', 'after-the-deadline', undefined, 'tooLate', 'notRead');
pair('second-token-not-read-first-certificate-revoked', 'token-not-verified', 'no-nonce', 'readable', 'notRead',
  {revocations: [{certificate: 'signer', revokedAt: '2026-12-05T00:00:00Z', reason: 1}]});
pair('not-read-and-root-not-trusted', 'root-not-trusted', undefined, 'notRead', 'readable', {trusted: ['first']});
pair('not-read-and-revocation-form', 'revocation-form', undefined, 'notRead', 'readable',
  {revocations: [{certificate: 'signer'}]});

// The two algorithms of SignerInfo in the readable token are replaced; its signature is not made again.
const digests = {'sha-224': '04', 'sha-256': '01', 'sha-384': '02', 'sha-512': '03', 'sha3-256': '08',
  'sha3-384': '09', 'sha3-512': '0a', shake128: '0b', shake256: '0c'};
const suitable = {44: Object.keys(digests).slice(1), 65: ['sha-384', 'sha-512', 'sha3-384', 'sha3-512', 'shake256'],
  87: ['sha3-512', 'shake256']};
const algorithms = Object.keys(suitable).flatMap(size => Object.entries(digests).map(([name, last]) => {
  const unread = suitable[size].includes(name);
  return {id: `ml-dsa-${size}-with-${name}`, expected: 'token-not-verified', unread,
    ...(unread && {limit: size === '87' ? 'digest-algorithm' : 'signature-algorithm'}),
    digestAlgorithmHex: seq(oid('6086480165030402' + last)).toString('hex'),
    signatureAlgorithmHex: signing[size].toString('hex')};
})).filter(({id}) => id !== 'ml-dsa-87-with-sha-512');
const signerStart = plain.indexOf(signerInfoOf(plain));
const algorithmChanges = {token: 'readable',
  digestAlgorithmAt: signerStart + plain.subarray(signerStart).indexOf(hashes.sha512[0]),
  signatureAlgorithmAt: plain.lastIndexOf(signing[87])};

const cms = 'RFC 5652, section ';
const base64 = list => Object.fromEntries(Object.entries(list).map(([name, value]) => [name, value.toString('base64')]));
const vector = {
  scope: 'Synthetic ML-DSA-87 RFC 3161 tokens, and a few of ML-DSA-44 and ML-DSA-65, that the test readers do not read or that are near such a token. Test signers issued the tokens and chose every genTime; no TSA took part. The limits belong to this component, and each names the clause that allows the form.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  operationDeadline: '2026-12-02T00:00:00Z',
  limitsBeforeTheSignature: {
    'no-certificates': `${cms}5.1, for no field and for an empty one; RFC 3161, section 2.4.1, omits them unless the request asks for them`,
    'more-certificates': `${cms}5.1; RFC 5816, section 2.1`,
    crls: `${cms}5.1`,
    'more-signer-infos': `${cms}5.1; RFC 3161, section 2.4.2, allows only signatures of the TSA, so all name one signer`,
    'signer-key-identifier': `${cms}5.3, with version 3`,
    'unsigned-attributes': `${cms}5.3`,
    'digest-algorithm': 'RFC 9882, section 3.3, table 1: SHA3-512 or SHAKE256 with ML-DSA-87',
    'signature-algorithm': 'RFC 9882, section 3.3: ML-DSA-44 or ML-DSA-65 with a digest algorithm of table 1',
    'certificate-extension': 'RFC 5280, section 4.2: an extension under 2.5.29 that is not critical and not recognized may be ignored',
    'certificate-name-string': 'RFC 5280, section 4.1.2.4: TeletexString, UniversalString or BMPString',
    'signing-certificate-v1': 'RFC 5816, section 2.2.1',
    'more-certificate-identifiers': 'RFC 5035, section 3: further certificates, or policies',
    'certificate-identifier-hash': 'RFC 5035, section 4: a hash algorithm other than SHA-256',
  },
  limitsAfterTheSignature: {
    'no-nonce': 'RFC 3161, section 2.4.2: required only if the request has one',
    ordering: 'RFC 3161, section 2.4.2: ordering is TRUE',
    tsa: 'RFC 3161, section 2.4.2; the name is not compared',
    extensions: 'RFC 3161, section 2.4.2, if none is critical',
    'imprint-algorithm': 'RFC 5754, section 2, for SHA-512 with NULL parameters; RFC 3161, section 2.4.2, for SHA3-512; the hash is not compared',
  },
  fieldTokens: {source: 'timestamp-token-fields.json', limits: {
    'without-nonce': 'no-nonce', 'tsa-field': 'tsa', 'extensions-field': 'extensions',
    'imprint-algorithm-with-null': 'imprint-algorithm', 'imprint-with-sha3-512': 'imprint-algorithm',
    'signer-with-sha3-512': 'digest-algorithm', 'without-certificate': 'no-certificates',
    'root-certificate-first': 'more-certificates', 'root-certificate-last': 'more-certificates',
    'empty-crl-field': 'crls', 'two-signer-infos': 'more-signer-infos',
    'signer-by-key-identifier': 'signer-key-identifier'}},
  rootsDerBase64: base64(roots),
  certificatesDerBase64: {signer: usual.certificate.toString('base64')},
  recordsBase64: base64(records),
  tokens: Object.fromEntries(Object.entries(tokens).map(([name, value]) => [name,
    {tokenDerSha256: digest('sha256', value), tokenDerBase64: value.toString('base64')}])),
  cases,
  algorithmChanges,
  algorithms,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/timestamp-token-not-read.json', import.meta.url),
  JSON.stringify(vector, null, 1) + '\n');
