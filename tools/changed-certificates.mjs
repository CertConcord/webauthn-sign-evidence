// The changed copies of a stored root certificate for the two vectors on the form of certificates.
// The caller of a reader configures the root, so a changed root needs no signature.
import {elements} from '../reference/fixed-timestamp-token.mjs';

export const hex = value => Buffer.from(value, 'hex'), cat = (...list) => Buffer.concat(list);
export function header(tag, length) {
  if (length < 0x80) return Buffer.from([tag, length]);
  const size = length.toString(16);
  const bytes = hex(size.length % 2 ? '0' + size : size);
  return cat(Buffer.from([tag, 0x80 | bytes.length]), bytes);
}
export function der(tag, ...list) {
  const content = cat(...list);
  return cat(header(tag, content.length), content);
}
export const seq = (...list) => der(0x30, ...list), oid = value => der(0x06, hex(value));
export const octets = (...list) => der(0x04, ...list), text = (tag, value) => der(tag, Buffer.from(value, 'latin1'));
export const parts = bytes => elements(bytes).map(node => node.raw);
export const TRUE = hex('0101ff');

// label is the common name in the root, otherAlgorithm an algorithm identifier that is not the one
// of its signature. outerAlgorithms and innerAlgorithms hold a value for each case on the two
// signature algorithms, and serialNumber has the name and the value of a case.
export function changedCertificates(root, {label, otherAlgorithm, outerAlgorithms, innerAlgorithms,
  serialNumber}) {
  const [signed, outer, signature] = parts(elements(root)[0].content);
  // Version, serial number, algorithm, issuer, validity, subject, public key, extensions
  const fields = parts(elements(signed)[0].content);
  const [constraints, usage] = parts(elements(elements(fields[7])[0].content)[0].content).slice(-2);
  const roots = [];
  // The part of the form that the cases from here on break.
  let part = 'one-certificate';

  // The changes that make the bytes from the stored root: the lengths at the start, and one place.
  function changesOf(bytes) {
    const changes = [];
    let from = 0;
    if (bytes.length > 8 && bytes[1] === 0x82 && bytes[4] === root[4] && bytes[5] === 0x82 &&
        !bytes.subarray(0, 8).equals(root.subarray(0, 8))) {
      changes.push({at: 0, remove: 8, insertHex: bytes.subarray(0, 8).toString('hex')});
      from = 8;
    }
    const shorter = Math.min(root.length, bytes.length);
    while (from < shorter && root[from] === bytes[from]) from++;
    let same = 0;
    while (same < shorter - from && root.at(-1 - same) === bytes.at(-1 - same)) same++;
    const remove = root.length - same - from;
    const insertHex = bytes.subarray(from, bytes.length - same).toString('hex');
    if (remove > 0 || insertHex) changes.push({at: from, remove, insertHex});
    return changes;
  }
  // A case is read, breaks the current part of the form, or breaks a named condition of the chain.
  const add = (id, expected, bytes) => roots.push({id, changes: changesOf(bytes),
    expected: expected === 'form' ? part : expected});
  const whole = (id, expected, ...list) => add(id, expected, seq(...list));
  const field = (id, expected, at, ...value) =>
    whole(id, expected, seq(...fields.slice(0, at), ...value, ...fields.slice(at + 1)), outer, signature);
  const retag = (value, tag) => cat(Buffer.from([tag]), value.subarray(1));
  const both = (id, tags, make) =>
    tags.forEach((tag, index) => make(`${id}-tag-${index ? 'smaller' : 'larger'}`, tag));
  const extensions = (id, expected, ...list) => field(id, expected, 7, der(0xa3, seq(...list)));

  add('stored', 'read', root);
  add('empty', 'form', Buffer.alloc(0));
  add('byte-after-the-certificate', 'form', cat(root, hex('00')));
  add('element-after-the-certificate', 'form', cat(root, hex('0500')));
  add('certificate-twice', 'form', cat(root, root));
  add('last-byte-missing', 'form', root.subarray(0, -1));
  both('certificate', [0x31, 0x2f], (id, tag) => add(id, 'form', retag(root, tag)));
  whole('element-after-the-signature', 'form', signed, outer, signature, hex('0500'));
  whole('no-signature', 'form', signed, outer);
  both('signed-fields', [0x31, 0x2f], (id, tag) => whole(id, 'form', retag(signed, tag), outer, signature));
  for (const [id, value] of Object.entries(outerAlgorithms)) whole(id, 'form', signed, value, signature);
  both('signature', [0x04, 0x02], (id, tag) => whole(id, 'form', signed, outer, retag(signature, tag)));
  const bits = elements(signature)[0].content;
  whole('one-unused-signature-bit', 'form', signed, outer, der(3, hex('01'), bits.subarray(1)));
  whole('signature-without-content', 'form', signed, outer, der(3));
  // The caller has configured the root, so its own signature is not verified.
  whole('another-root-signature', 'read', signed, outer, der(3, bits.subarray(0, -1), Buffer.from([bits.at(-1) ^ 1])));

  part = 'signed-fields';
  field('no-version', 'form', 0);
  field('version-2', 'form', 0, hex('a003020101'));
  field('version-4', 'form', 0, hex('a003020103'));
  both('version', [0xa1, 0x9f], (id, tag) => field(id, 'form', 0, retag(fields[0], tag)));
  field(serialNumber.id, 'read', 1, serialNumber.value);
  both('serial-number', [0x03, 0x01], (id, tag) => field(id, 'form', 1, retag(fields[1], tag)));
  field('serial-number-not-minimal', 'form', 1, hex('02020001'));
  field('serial-number-without-content', 'form', 1, hex('0200'));
  for (const [id, value] of Object.entries(innerAlgorithms)) field(id, 'form', 2, value);
  whole('another-algorithm-in-both-places', 'form', seq(...fields.slice(0, 2), otherAlgorithm, ...fields.slice(3)), otherAlgorithm, signature);

  part = 'names-of-the-certificate';
  const CN = oid('550403'), named = (...attribute) => seq(der(0x31, seq(...attribute)));
  const issuer = (id, expected, value) => field('issuer-' + id, expected, 3, value);
  issuer('of-another-name', 'read', named(CN, text(0x0c, 'another issuer')));
  issuer('in-a-printable-string', 'read', named(CN, text(0x13, "Az09 '()+,-./:=?")));
  issuer('with-two-attributes-in-one-set', 'read', seq(der(0x31, seq(oid('550403'), text(0x0c, 'a')), seq(oid('55040a'), text(0x0c, 'b')))));
  both('issuer', [0x31, 0x2f], (id, tag) => field(id, 'form', 3, retag(fields[3], tag)));
  issuer('without-a-set', 'form', seq());
  issuer('with-an-empty-set', 'form', seq(der(0x31)));
  both('issuer-set', [0x32, 0x30], (id, tag) => field(id, 'form', 3, seq(der(tag, seq(CN, text(0x0c, 'a'))))));
  both('issuer-attribute', [0x31, 0x2f], (id, tag) => field(id, 'form', 3, seq(der(0x31, der(tag, CN, text(0x0c, 'a'))))));
  issuer('attribute-without-a-value', 'form', named(CN));
  issuer('attribute-with-two-values', 'form', named(CN, text(0x0c, 'a'), text(0x0c, 'a')));
  both('issuer-attribute-type', [0x07, 0x05], (id, tag) => field(id, 'form', 3, named(retag(CN, tag), text(0x0c, 'a'))));
  issuer('attribute-type-without-content', 'form', named(oid(''), text(0x0c, 'a')));
  issuer('attribute-type-without-an-end', 'form', named(oid('550483'), text(0x0c, 'a')));
  issuer('attribute-type-not-minimal', 'form', named(oid('55048003'), text(0x0c, 'a')));
  both('issuer-string', [0x0d, 0x0b], (id, tag) => field(id, 'form', 3, named(CN, text(tag, 'a'))));
  both('issuer-printable-string', [0x14, 0x12], (id, tag) => field(id, 'form', 3, named(CN, text(tag, '1'))));
  issuer('with-an-empty-string', 'form', named(CN, text(0x0c, '')));
  issuer('not-utf-8', 'form', named(CN, text(0x0c, 'a\xff')));
  issuer('with-a-surrogate-in-utf-8', 'form', named(CN, text(0x0c, '\xed\xa0\x80')));
  issuer('with-another-character-in-a-printable-string', 'form', named(CN, text(0x13, 'a@b')));

  part = 'validity-period';
  const from = text(0x17, '261130000000Z'), to = text(0x17, '271201000000Z');
  const validity = (id, expected, ...times) => field('validity-' + id, expected, 4, seq(...times));
  validity('until-2050', 'read', from, text(0x18, '20500101000000Z'));
  validity('until-2049', 'read', from, text(0x17, '491231235959Z'));
  validity('until-9999', 'read', from, text(0x18, '99991231235959Z'));
  validity('from-1950', 'read', text(0x17, '500101000000Z'), to);
  validity('until-february-29', 'read', from, text(0x17, '280229000000Z'));
  both('validity', [0x31, 0x2f], (id, tag) => field(id, 'form', 4, der(tag, from, to)));
  validity('with-one-time', 'form', from);
  validity('with-three-times', 'form', from, to, to);
  both('utc-time', [0x19, 0x16], (id, tag) => validity('of-' + id, 'form', from, retag(to, tag)));
  both('generalized-time', [0x19, 0x17], (id, tag) => validity('of-' + id, 'form', from, text(tag, '20500101000000Z')));
  validity('until-2049-in-generalized-time', 'form', from, text(0x18, '20491231235959Z'));
  validity('without-seconds', 'form', from, text(0x17, '2712010000Z'));
  validity('with-an-offset', 'form', from, text(0x17, '271201000000+0000'));
  validity('without-z', 'form', from, text(0x17, '271201000000'));
  validity('with-a-fraction', 'form', from, text(0x18, '20500101000000.5Z'));
  validity('with-a-fraction-in-utc-time', 'form', from, text(0x17, '271201000000.5Z'));
  validity('with-month-13', 'form', from, text(0x17, '271301000000Z'));
  validity('with-february-30', 'form', from, text(0x17, '280230000000Z'));
  validity('with-february-29-in-a-common-year', 'form', from, text(0x17, '270229000000Z'));
  validity('with-hour-24', 'form', from, text(0x17, '271201240000Z'));
  validity('with-second-60', 'form', from, text(0x17, '271201000060Z'));

  part = 'names-of-the-certificate';
  const subject = (id, expected, value) => field('subject-' + id, expected, 5, value);
  subject('of-another-name', 'same-name', named(CN, text(0x0c, label + '2')));
  subject('in-another-case', 'same-name', named(CN, text(0x0c, label.toLowerCase())));
  subject('with-two-spaces', 'same-name', named(CN, text(0x0c, label.slice(0, 11) + ' ' + label.slice(11))));
  subject('in-a-printable-string', 'same-name', named(CN, text(0x13, label)));
  subject('without-a-set', 'form', seq());
  subject('not-utf-8', 'form', named(CN, text(0x0c, 'a\xff')));

  part = 'signed-fields';
  const [keyAlgorithm, key] = parts(elements(fields[6])[0].content), raw = elements(key)[0].content;
  const publicKey = (id, expected, ...list) => field('key-' + id, expected, 6, seq(...list));
  publicKey('with-another-last-byte', 'root-signature', keyAlgorithm, der(3, raw.subarray(0, -1), Buffer.from([raw.at(-1) ^ 1])));
  publicKey('of-another-algorithm', 'form', otherAlgorithm, key);
  publicKey('with-an-unused-bit', 'form', keyAlgorithm, der(3, hex('01'), raw.subarray(1)));
  publicKey('one-byte-shorter', 'form', keyAlgorithm, der(3, raw.subarray(0, -1)));
  publicKey('one-byte-longer', 'form', keyAlgorithm, der(3, raw, hex('00')));
  publicKey('without-bits', 'form', keyAlgorithm);
  both('key-bits', [0x04, 0x02], (id, tag) => field(id, 'form', 6, seq(keyAlgorithm, retag(key, tag))));
  field('no-key', 'form', 6);

  const after = (id, expected, ...list) => field(id, expected, 7, ...list), X = fields[7];
  after('both-unique-identifiers', 'read', hex('810200ff'), hex('820200ff'), X);
  after('second-unique-identifier', 'read', hex('820200ff'), X);
  after('unique-identifiers-in-another-order', 'form', hex('820200ff'), hex('810200ff'), X);
  after('first-unique-identifier-twice', 'form', hex('810200ff'), hex('810200ff'), X);
  after('unique-identifier-after-the-extensions', 'form', X, hex('810200ff'));
  after('unique-identifier-constructed', 'form', hex('a10200ff'), X);
  after('unique-identifier-with-a-set-unused-bit', 'form', hex('810201ff'), X);
  after('unique-identifier-with-unused-bits-and-no-bits', 'form', hex('810103'), X);
  after('unique-identifier-without-content', 'form', hex('8100'), X);
  after('null-after-the-key', 'form', hex('0500'), X);
  both('extensions', [0xa4, 0xa2], (id, tag) => after(id, 'form', retag(X, tag)));
  after('extensions-twice', 'form', X, X);
  after('extensions-without-a-list', 'form', der(0xa3));
  after('extensions-with-two-lists', 'form', der(0xa3, seq(constraints, usage), seq(usage)));
  part = 'extensions';
  both('extension-list', [0x31, 0x2f], (id, tag) => after(id, 'form', der(0xa3, der(tag, constraints, usage))));
  extensions('empty-extension-list', 'form');

  const UNKNOWN = '883703', C = '551d13', U = '551d0f', E = '551d25';
  const unknown = (id, expected, ...list) => extensions('extension-' + id, expected, constraints, usage, seq(...list));
  unknown('unknown', 'read', oid(UNKNOWN), octets(hex('0500')));
  unknown('unknown-and-critical', 'form', oid(UNKNOWN), TRUE, octets(hex('0500')));
  unknown('unknown-and-not-der', 'read', oid(UNKNOWN), octets(hex('ff')));
  unknown('without-a-value', 'form', oid(UNKNOWN));
  unknown('with-only-a-critical-flag', 'form', oid(UNKNOWN), TRUE);
  unknown('without-content', 'form');
  unknown('critical-false', 'form', oid(UNKNOWN), hex('010100'), octets());
  unknown('critical-not-der-true', 'form', oid(UNKNOWN), hex('0101fe'), octets());
  unknown('critical-of-two-bytes', 'form', oid(UNKNOWN), hex('0102ffff'), octets());
  both('extension-critical', [0x02, 0x00], (id, tag) => extensions(id, 'form', constraints, usage, seq(oid(UNKNOWN), retag(TRUE, tag), octets())));
  unknown('with-two-critical-flags', 'form', oid(UNKNOWN), TRUE, TRUE, octets());
  unknown('with-two-values', 'form', oid(UNKNOWN), octets(), octets());
  unknown('with-three-values', 'form', oid(UNKNOWN), octets(), octets(), octets());
  both('extension-value', [0x05, 0x03], (id, tag) => extensions(id, 'form', constraints, usage, seq(oid(UNKNOWN), retag(octets(), tag))));
  both('extension-identifier', [0x07, 0x05], (id, tag) => extensions(id, 'form', constraints, usage, seq(retag(oid(UNKNOWN), tag), octets())));
  unknown('identifier-one-byte-shorter', 'read', oid('8837'), octets(hex('0500')));
  unknown('identifier-with-an-open-end', 'form', oid('883783'), octets(hex('0500')));
  unknown('identifier-not-minimal', 'form', oid('88378003'), octets(hex('0500')));
  both('extension', [0x31, 0x2f], (id, tag) => extensions(id, 'form', constraints, usage, der(tag, oid(UNKNOWN), octets())));
  extensions('unknown-extension-twice', 'form', constraints, usage, seq(oid(UNKNOWN), octets()), seq(oid(UNKNOWN), TRUE, octets()));
  extensions('basic-constraints-twice', 'form', constraints, constraints, usage);
  extensions('key-usage-twice', 'form', constraints, usage, usage);
  // Other extensions of RFC 5280 change what a certificate may be used for, and no reader applies them.
  unknown('name-constraints', 'form', oid('551d1e'), TRUE, octets(hex('3000')));
  unknown('certificate-policies', 'form', oid('551d20'), octets(seq(seq(oid('551d2000')))));
  unknown('under-the-same-arc-with-more-bytes', 'form', oid('551d2501'), octets(hex('0500')));
  unknown('of-the-next-arc', 'read', oid('551e13'), octets(hex('0500')));
  unknown('of-the-previous-arc', 'read', oid('551c13'), octets(hex('0500')));

  const ca = (id, expected, ...value) => extensions('constraints-' + id, expected, seq(oid(C), TRUE, octets(...value)), usage);
  extensions('constraints-not-critical', 'read', seq(oid(C), octets(seq(TRUE))), usage);
  extensions('no-constraints', 'ca-certificate', usage);
  ca('without-ca', 'ca-certificate', seq());
  ca('with-path-length-0', 'read', seq(TRUE, hex('020100')));
  ca('with-path-length-1', 'read', seq(TRUE, hex('020101')));
  ca('with-path-length-and-no-ca', 'form', seq(hex('020100')));
  ca('with-a-negative-path-length', 'form', seq(TRUE, hex('0201ff')));
  ca('with-a-path-length-not-minimal', 'form', seq(TRUE, hex('02020001')));
  ca('with-two-path-lengths', 'form', seq(TRUE, hex('020100'), hex('020100')));
  both('constraints-path-length', [0x03, 0x01], (id, tag) => ca(id.slice(12), 'form', seq(TRUE, Buffer.from([tag, 1, 0]))));
  ca('ca-false', 'form', seq(hex('010100')));
  ca('ca-not-der-true', 'form', seq(hex('0101fe')));
  ca('ca-of-two-bytes', 'form', seq(hex('0102ffff')));
  both('constraints-ca', [0x02, 0x00], (id, tag) => ca(id.slice(12), 'form', seq(retag(TRUE, tag))));
  both('constraints-list', [0x31, 0x2f], (id, tag) => ca(id.slice(12), 'form', der(tag, TRUE)));
  ca('without-a-list', 'form');
  ca('with-two-lists', 'form', seq(TRUE), seq(TRUE));

  const use = (id, expected, value) => extensions('usage-' + id, expected, constraints, seq(oid(U), TRUE, octets(hex(value))));
  extensions('no-key-usage', 'read', constraints);
  extensions('usage-not-critical', 'read', constraints, seq(oid(U), octets(hex('03020204'))));
  use('certificate-and-crl-signing', 'read', '03020106');
  use('every-bit', 'read', '030307ff80');
  use('certificate-signing-with-zero-bits', 'read', '03020004');
  use('crl-signing-only', 'certificate-signing', '03020102');
  use('key-agreement-only', 'certificate-signing', '03020308');
  use('every-bit-but-certificate-signing', 'certificate-signing', '030307fb80');
  use('digital-signature-only', 'certificate-signing', '03020780');
  use('decipher-only', 'certificate-signing', '0303070080');
  use('zero-bits', 'form', '03020700');
  use('no-bits', 'form', '030100');
  use('no-content', 'form', '0300');
  use('eight-unused-bits', 'form', '0303080400');
  use('set-unused-bit', 'form', '03020306');
  use('certificate-signing-in-an-unused-bit', 'form', '03020384');
  use('two-bit-strings', 'form', '0302020403020204');
  use('bits-tag-larger', 'form', '04020204');
  use('bits-tag-smaller', 'form', '02020204');

  const purposes = (id, expected, ...value) => extensions('purposes-' + id, expected, constraints, usage, seq(oid(E), octets(...value)));
  purposes('for-timestamping', 'read', seq(oid('2b06010505070308')));
  purposes('for-another-use', 'read', seq(oid('2b06010505070301')));
  purposes('empty', 'form', seq());
  purposes('without-a-list', 'form');
  purposes('with-two-lists', 'form', seq(oid('2b06010505070308')), seq(oid('2b06010505070308')));
  both('purposes-list', [0x31, 0x2f], (id, tag) => purposes(id.slice(9), 'form', der(tag, oid('2b06010505070308'))));
  both('purposes-identifier', [0x07, 0x05], (id, tag) => purposes(id.slice(9), 'form', seq(retag(oid('2b06010505070308'), tag))));
  purposes('with-an-open-identifier', 'form', seq(oid('2b06010505070388')));
  return {roots, field, fields, constraints, usage, keyAlgorithm, key, signed, outer, signature, retag,
    both, extensions, unknown, publicKey, startPart: name => { part = name; }};
}

// The stored RSA response with this list of extensions in the certificate of its signer
function replaced(response, list) {
  const path = [1, 1, 0, 3, 0, 0, -1, 0];
  const build = (raw, [index, ...rest]) => {
    const [node] = elements(raw), children = elements(node.content).map(child => child.raw);
    if (index === undefined) return der(node.tag, ...list);
    const at = index < 0 ? children.length + index : index;
    children[at] = build(children[at], rest);
    return der(node.tag, ...children);
  };
  return build(response, path);
}
export function signerChanges(from, rsaSigner, list) {
  const to = replaced(from, list);
  // The lengths of the outer elements all have two bytes, so equal parts align from both ends.
  const changes = [];
  let start = 0, same = 0;
  const outerEnd = from.indexOf(rsaSigner) + 8;
  if (to.length === from.length) while (from[start] === to[start]) start++;
  else {
    changes.push({at: 0, remove: outerEnd, insertHex: to.subarray(0, outerEnd).toString('hex')});
    start = outerEnd;
    while (from[start] === to[start]) start++;
  }
  while (from.at(-1 - same) === to.at(-1 - same) && same < Math.min(from.length, to.length) - start) same++;
  changes.push({at: start, remove: from.length - same - start,
    insertHex: to.subarray(start, to.length - same).toString('hex')});
  return changes;
}

// The element at the path, and the elements around it from the outside in
export function walk(raw, path) {
  let [node] = elements(raw);
  const around = [];
  for (const index of path) {
    around.push(node);
    node = elements(node.content)[index];
  }
  return {node, around};
}
// The changes that put these bytes in the place of the content at the path, with the new lengths
export function replaceContent(raw, path, content) {
  const {node, around} = walk(raw, path);
  const offset = part => part.byteOffset - raw.byteOffset;
  const changes = [];
  let more = 0;
  const put = (element, length) => {
    const old = element.raw.length - element.content.length, now = header(element.tag, length);
    if (!now.equals(element.raw.subarray(0, old)))
      changes.unshift({at: offset(element.raw), remove: old, insertHex: now.toString('hex')});
    return now.length - old;
  };
  changes.push({at: offset(node.content), remove: node.content.length, insertHex: content.toString('hex')});
  more = content.length - node.content.length;
  more += put(node, content.length);
  for (const element of around.reverse()) more += put(element, element.content.length + more);
  return changes;
}
export function apply(raw, changes) {
  for (const {at, remove, insertHex} of [...changes].reverse())
    raw = Buffer.concat([raw.subarray(0, at), hex(insertHex), raw.subarray(at + remove)]);
  return raw;
}
