"""Reads the ML-DSA-87 timestamp tokens of this package by the text of draft.md.

The section "Form of the timestamp tokens that the tests read" gives the form, and RFC 3161,
RFC 5652 and RFC 5280 the encoding. This is no general verifier: like the test reader it leaves
the policy, the serial number of a token and the nonce value unread. responses.py
reads the RSA responses.
"""
import base64
import datetime
import hashlib
import re

from reader import Refused, need, signature_valid

oid = bytes.fromhex
SIGNED_DATA = oid('2a864886f70d010702')
TST_INFO = oid('2a864886f70d0109100104')
CONTENT_TYPE = oid('2a864886f70d010903')
MESSAGE_DIGEST = oid('2a864886f70d010904')
SIGNING_CERTIFICATE = oid('2a864886f70d010910020c')
SIGNING_TIME = oid('2a864886f70d010905')
# The identifier that RFC 6211 prints, and the one that IANA registers
ALGORITHM_PROTECTION = oid('2a864886f70d010934'), oid('2a864886f70d0109100234')
SIGNING_CERTIFICATE_V2 = oid('2a864886f70d010910022f')
BASIC_CONSTRAINTS = oid('551d13')
KEY_USAGE = oid('551d0f')
EXTENDED_KEY_USAGE = oid('551d25')
PROCESSED = (BASIC_CONSTRAINTS, KEY_USAGE, EXTENDED_KEY_USAGE)
SUBJECT_KEY_IDENTIFIER = oid('551d0e')
AUTHORITY_KEY_IDENTIFIER = oid('551d23')
TIMESTAMPING = oid('2b06010505070308')
SHA512 = oid('0609608648016503040203')
ML_DSA_87 = oid('0609608648016503040313')
SEQUENCE, SET, OCTETS, OID, INTEGER, BITS = 0x30, 0x31, 0x04, 0x06, 0x02, 0x03
TRUE = b'\x01\x01\xff'
CERTIFICATE_EXTENSIONS = oid('551d')
ALGORITHM = oid('300b') + ML_DSA_87
PUBLIC_KEY = oid('30820a32') + ALGORITHM + oid('03820a2100')
RSA_SIGNING = oid('300d06092a864886f70d01010b0500')
RSA_KEY = oid('300d06092a864886f70d0101010500')
# rsaEncryption and id-RSASSA-PSS
RSA_IDENTIFIERS = oid('06092a864886f70d010101'), oid('06092a864886f70d01010a')
EPOCH = datetime.datetime(1970, 1, 1)
NULL = b'\x05\x00'
SHA256, SHA384, SHA3_256, SHA3_384, SHA3_512, SHAKE128, SHAKE256 = (
    oid('06096086480165030402') + bytes([last]) for last in (1, 2, 8, 9, 10, 11, 12))
# RFC 9882, table 1
SUITABLE = {
    oid('0609608648016503040311'): {SHA256, SHA384, SHA512, SHA3_256, SHA3_384, SHA3_512, SHAKE128, SHAKE256},
    oid('0609608648016503040312'): {SHA384, SHA512, SHA3_384, SHA3_512, SHAKE256},
    ML_DSA_87: {SHA512, SHA3_512, SHAKE256}}


class NotRead(Refused):
    """The rule that fails is a limit of this reader: a standard allows the form."""

    def __init__(self, reason, limit):
        super().__init__(reason)
        self.limit = limit


def need_read(condition, reason, limits):
    """Like need. limits gives the name of a limit for each form that is allowed but not read."""
    if condition:
        return
    try:
        name = next((name for name, holds in limits.items() if holds()), None)
    except (Refused, IndexError):
        name = None
    raise Refused(reason) if name is None else NotRead(reason, name)


def again(error, reason):
    """The same refusal under the name of the rule around it."""
    limit = getattr(error, 'limit', None)
    return Refused(reason) if limit is None else NotRead(reason, limit)


def elements(raw):
    """Splits DER into (tag, content, whole element)."""
    result = []
    while raw:
        need(raw[0] & 0x1f != 0x1f, 'tag form')
        need(len(raw) > 1, 'length')
        length, header = raw[1], 2
        if length >= 0x80:
            count = length & 0x7f
            need(1 <= count <= 3 and len(raw) >= 2 + count, 'length form')
            header += count
            length = int.from_bytes(raw[2:header], 'big')
            need(length >= 0x80 and length >= 1 << 8 * (count - 1), 'length form')
        need(len(raw) >= header + length, 'length')
        result.append((raw[0], raw[header:header + length], raw[:header + length]))
        raw = raw[header + length:]
    return result


def only(raw, tag, reason):
    found = elements(raw)
    need(len(found) == 1 and found[0][0] == tag, reason)
    return found[0][1]


def tags(found):
    return [tag for tag, _, _ in found]


def certificate_time(tag, content):
    """UTCTime or GeneralizedTime in the form of RFC 5280, in microseconds since 1970."""
    need(re.fullmatch({0x17: rb'[0-9]{12}Z', 0x18: rb'[0-9]{14}Z'}.get(tag, rb'(?!)'), content),
         'certificate time')
    text = content[:-1].decode()
    if tag == 0x17:  # Years 50 to 99 are in the twentieth century.
        text = ('19' if text[:2] >= '50' else '20') + text
    time = datetime.datetime.strptime(text, '%Y%m%d%H%M%S')
    return (time - EPOCH) // datetime.timedelta(microseconds=1)


def certificate(raw):
    signed, signing, signature = elements(only(raw, SEQUENCE, 'certificate'))
    fields = elements(signed[1])
    if fields[0][0] == 0xa0:
        fields = fields[1:]
    key_algorithm, key = elements(fields[5][1])
    is_ca = False
    for tag, content, _ in fields[6:]:
        if tag == 0xa3:
            for _, extension, _ in elements(only(content, SEQUENCE, 'certificate')):
                parts = elements(extension)
                if parts[0][1] == BASIC_CONSTRAINTS:
                    constraints = elements(only(parts[-1][1], SEQUENCE, 'certificate'))
                    is_ca = bool(constraints) and constraints[0][2] == TRUE
    return {'signed': signed[2], 'signature': signature[1][1:], 'issuer': fields[2][2],
            'validity': [certificate_time(*time[:2]) for time in elements(fields[3][1])],
            'subject': fields[4][2], 'algorithm': key_algorithm[1], 'key': key[1][1:],
            'afterKey': b''.join(field[2] for field in fields[6:]),
            'ca': is_ca, 'serialNumber': fields[0][2], 'signatureAlgorithm': signing[1]}


def extension_values(listed, identifier, reason):
    """The value and the critical flag of each extension with this identifier."""
    values = []
    for tag, content, _ in listed:
        parts = elements(content)
        if parts and parts[0][:2] == (OID, identifier):
            critical = [part[2] for part in parts[1:-1]]
            need(tag == SEQUENCE and critical in ([], [TRUE]) and parts[-1][0] == OCTETS, reason)
            values.append((parts[-1][1], critical == [TRUE]))
    return values


def for_timestamping(after_key, rsa=False):
    """The certificate with these bytes after its public key is one for timestamping.

    The bits that RFC 9881 section 5 forbids are not checked for an RSA signer.
    """
    reason = 'certificate purpose'
    try:
        fields = [content for tag, content, _ in elements(after_key) if tag == 0xa3]
        need(len(fields) == 1, reason)
        listed = elements(only(fields[0], SEQUENCE, reason))
        purposes = extension_values(listed, EXTENDED_KEY_USAGE, reason)
        need(len(purposes) == 1 and purposes[0][1], reason)
        need(only(only(purposes[0][0], SEQUENCE, reason), OID, reason) == TIMESTAMPING, reason)
        for _, content, _ in listed:  # An extension that is not processed has no critical flag.
            parts = elements(content)
            need(parts, reason)
            identifier = object_identifier(parts[0], reason)
            need(identifier in PROCESSED or len(parts) == 2, reason)
        reason = 'certificate key usage'
        usages = extension_values(listed, KEY_USAGE, reason)
        need(len(usages) <= 1, reason)
        for value, _ in usages:
            bits = only(value, BITS, reason)
            need(len(bits) > 1 and bits[0] < 8, reason)
            need(int.from_bytes(bits[1:], 'big') % (1 << bits[0]) == 0, reason)
            need(bits[-1] >> bits[0] & 1, reason)  # The last used bit of a list in DER is set.
            need(bits[1] >= 0x40, reason)  # One of the first two bits is set.
            named = int.from_bytes(bits[1:3].ljust(2, b'\0'), 'big')  # The first bit is the highest.
            if not rsa:
                need(not any(named >> 15 - place & 1 for place in (2, 3, 4, 7, 8)), reason)
            if named >> 15 - 5 & 1:
                limits = extension_values(listed, BASIC_CONSTRAINTS, reason)
                need(len(limits) == 1, reason)
                held = elements(only(limits[0][0], SEQUENCE, reason))
                need(held and held[0][2] == TRUE, reason)
    except Refused:
        raise Refused(reason) from None


def bits(content, reason):
    need(content and content[0] < 8, reason)
    need(int.from_bytes(content[1:], 'big') % (1 << content[0]) == 0, reason)
    need(len(content) > 1 or content[0] == 0, reason)
    return content[1:]


def whole_number(content, reason):
    need(content and not (len(content) > 1 and (content[0] == 0 and content[1] < 0x80 or
                                                content[0] == 0xff and content[1] >= 0x80)), reason)
    return int.from_bytes(content, 'big', signed=True)


def object_identifier(element, reason):
    tag, content, _ = element
    need(tag == OID and content and content[-1] < 0x80, reason)
    # A number starts at the first byte and after each byte without the high bit.
    need(all(value != 0x80 or at > 0 and content[at - 1] >= 0x80
             for at, value in enumerate(content)), reason)
    return content


def digest_identifiers(content, reason):
    try:
        for tag, held, _ in elements(content):
            need(tag == SEQUENCE, reason)
            identifiers = elements(held)
            need(identifiers, reason)
            object_identifier(identifiers[0], reason)
    except Refused:
        raise Refused(reason) from None


def certificate_name(raw, reason):
    sets = elements(only(raw, SEQUENCE, reason))
    need(sets, reason)
    for tag, content, _ in sets:
        attributes = elements(content)
        need(tag == SET and attributes, reason)
        for kind, attribute, _ in attributes:
            parts = elements(attribute)
            need(kind == SEQUENCE and len(parts) == 2, reason)
            object_identifier(parts[0], reason)
            string, value, _ = parts[1]
            need(value, reason)
            need_read(string in (0x0c, 0x13), reason,
                      {'certificate-name-string': lambda string=string: string in (0x14, 0x1c, 0x1e)})
            if string == 0x0c:
                value.decode('utf-8')
            else:
                need(re.fullmatch(rb"[A-Za-z0-9 '()+,\-./:=?]+", value), reason)
        in_order(content, reason)


def read_extensions(content, reason, rsa):
    """Tells if they are those of a CA that may sign certificates, and the key identifiers."""
    known = PROCESSED
    if rsa:
        known += (SUBJECT_KEY_IDENTIFIER, AUTHORITY_KEY_IDENTIFIER)
    listed = elements(only(content, SEQUENCE, reason))
    need(listed, reason)
    values, critical = {}, set()
    for tag, extension, _ in listed:
        need(tag == SEQUENCE, reason)
        kind, *rest = elements(extension)
        identifier = object_identifier(kind, reason)
        need(identifier not in values, reason)
        if len(rest) == 2:
            need(rest.pop(0)[2] == TRUE and identifier in PROCESSED, reason)
            critical.add(identifier)
        need(tags(rest) == [OCTETS], reason)
        need_read(identifier in known or not identifier.startswith(CERTIFICATE_EXTENSIONS), reason,
                  {'certificate-extension': lambda: True})
        values[identifier] = rest[0][1]
    is_ca, usage = False, None
    if BASIC_CONSTRAINTS in values:
        parts = elements(only(values[BASIC_CONSTRAINTS], SEQUENCE, reason))
        need(len(parts) <= 2 and (not parts or parts[0][2] == TRUE), reason)
        for tag, length, _ in parts[1:]:
            need(tag == INTEGER and whole_number(length, reason) >= 0, reason)
        is_ca = bool(parts)
    if KEY_USAGE in values:
        usage = bits(only(values[KEY_USAGE], BITS, reason), reason)
        # DER leaves out the 0 bits at the end of a list of named bits.
        unused = only(values[KEY_USAGE], BITS, reason)[0]
        need(usage and usage[-1] >> unused & 1, reason)
    if EXTENDED_KEY_USAGE in values:
        purposes = elements(only(values[EXTENDED_KEY_USAGE], SEQUENCE, reason))
        need(purposes, reason)
        for purpose in purposes:
            object_identifier(purpose, reason)
    subject_key = authority_key = None
    if rsa and SUBJECT_KEY_IDENTIFIER in values:
        subject_key = only(values[SUBJECT_KEY_IDENTIFIER], OCTETS, reason)
        need(subject_key, reason)
    if rsa and AUTHORITY_KEY_IDENTIFIER in values:
        authority_key = only(only(values[AUTHORITY_KEY_IDENTIFIER], SEQUENCE, reason), 0x80, reason)
        need(authority_key, reason)
    # The purposes of a root are not applied, so critical ones are refused.
    signs = is_ca and EXTENDED_KEY_USAGE not in critical and (usage is None or usage[0] & 4 != 0)
    return {'signsCertificates': signs,
            'subjectKey': subject_key, 'authorityKey': authority_key}


def public_key(raw, reason, rsa):
    """The key bits of an ML-DSA-87 key, or of an RSA key with an exponent inside its limits."""
    if not rsa:
        need(raw.startswith(PUBLIC_KEY), reason)
        return raw[len(PUBLIC_KEY):]
    algorithm, held = elements(only(raw, SEQUENCE, reason))
    need(algorithm[2] == RSA_KEY and held[0] == BITS and held[1][:1] == b'\0', reason)
    numbers = elements(only(held[1][1:], SEQUENCE, reason))
    need(tags(numbers) == [INTEGER, INTEGER], reason)
    modulus, exponent = (whole_number(number, reason) for _, number, _ in numbers)
    need(exponent % 2 == 1 and 3 <= exponent < modulus, reason)
    return held[1][1:]


def revocation_key(raw):
    """The key in a certificate of a fact or a token: its bit string, and the modulus of an RSA key."""
    signed = elements(only(raw, SEQUENCE, 'certificate'))[0]
    fields = [field for field in elements(signed[1]) if field[0] != 0xa0]
    algorithm, key = elements(only(fields[5][2], SEQUENCE, 'certificate'))
    need((algorithm[0], key[0]) == (SEQUENCE, BITS) and key[1] and key[1][0] < 8, 'certificate')
    identifier, *parameters = elements(algorithm[1])
    object_identifier(identifier, 'certificate')
    need(len(parameters) < 2, 'certificate')
    if identifier[2] == ML_DSA_87:
        need(len(key[1]) == 2593 and key[1][0] == 0, 'certificate')
    if identifier[2] not in RSA_IDENTIFIERS:
        return key[1], None
    need(key[1][0] == 0, 'certificate')
    numbers = elements(only(key[1][1:], SEQUENCE, 'certificate'))
    need(tags(numbers) == [INTEGER, INTEGER], 'certificate')
    modulus, exponent = (whole_number(number, 'certificate') for _, number, _ in numbers)
    need(modulus > 0 and exponent > 0, 'certificate')
    return key[1], modulus


def token_certificate(raw, reason, rsa=False):
    """One of the two certificates of a token, in the form that the draft gives."""
    signing = RSA_SIGNING if rsa else ALGORITHM
    try:
        parts = elements(only(raw, SEQUENCE, reason))
        need(tags(parts) == [SEQUENCE, SEQUENCE, BITS] and parts[1][2] == signing and
             parts[2][1][:1] == b'\0', reason)
        fields = elements(parts[0][1])
        need(tags(fields[:7]) == [0xa0, INTEGER, SEQUENCE, SEQUENCE, SEQUENCE, SEQUENCE, SEQUENCE],
             reason)
        version, number, inner, issuer, period, subject, key = (field[2] for field in fields[:7])
        need(version == oid('a003020102') and inner == signing, reason)
        whole_number(fields[1][1], reason)
        certificate_name(issuer, reason)
        certificate_name(subject, reason)
        times = elements(fields[4][1])
        need(len(times) == 2, reason)
        validity = [certificate_time(tag, content) for tag, content, _ in times]
        need(all(tag == 0x17 or content >= b'2050' for tag, content, _ in times), reason)
        key = public_key(key, reason, rsa)
        others = {tag: content for tag, content, _ in fields[7:]}
        need(tags(fields[7:]) == [tag for tag in (0x81, 0x82, 0xa3) if tag in others], reason)
        for tag in (0x81, 0x82):
            if tag in others:
                bits(others[tag], reason)
        extensions = (read_extensions(others[0xa3], reason, rsa) if 0xa3 in others else
                      {'signsCertificates': False, 'subjectKey': None, 'authorityKey': None})
    except (Refused, ValueError) as error:
        raise again(error, reason) from None
    return {'signed': parts[0][2], 'signature': parts[2][1][1:], 'issuer': issuer,
            'subject': subject, 'serialNumber': number, 'validity': validity,
            'key': key, 'afterKey': b''.join(field[2] for field in fields[7:]), **extensions}


def valid(key, message, signature):
    return signature_valid('ml-dsa-87', key, message, signature)


def signed_attributes(content):
    found = {}
    for tag, attribute, _ in elements(content):
        need(tag == SEQUENCE, 'attribute form')
        parts = elements(attribute)
        need(tags(parts) == [OID, SET], 'attribute form')
        object_identifier(parts[0], 'DER structure')
        need(parts[0][1] not in found, 'repeated attribute')
        found[parts[0][1]] = parts[1][1]
    return found


def in_order(content, reason):
    """DER writes the elements of a SET OF in the order of their bytes."""
    found = [whole for _, _, whole in elements(content)]
    need(found == sorted(found), reason)


def values_in_order(attributes, form, order):
    """The values of each attribute are whole DER elements in the order of their bytes."""
    for held in attributes.values():
        try:
            elements(held)
        except Refused:
            raise Refused(form) from None
        in_order(held, order)


def value_counts(attributes, reason):
    """A signing time and an algorithm protection have one value."""
    for kind in (SIGNING_TIME, *ALGORITHM_PROTECTION):
        try:
            need(kind not in attributes or len(elements(attributes[kind])) == 1, reason)
        except Refused:
            raise Refused(reason) from None


def algorithm_protection(attributes, digest, signature, reason):
    """The attribute names the two algorithms of the signer, and no MAC algorithm."""
    def algorithm(content):
        name, *parameters = elements(content)
        return [name, *([] if parameters == [(0x05, b'', b'\x05\x00')] else parameters)]

    for kind in ALGORITHM_PROTECTION:
        if kind in attributes:
            try:
                stated = elements(only(attributes[kind], SEQUENCE, reason))
                need(tags(stated) == [SEQUENCE, 0xa1], reason)
                need(algorithm(stated[0][1]) == algorithm(digest), reason)
            except (Refused, ValueError):
                raise Refused(reason) from None
            need(stated[1][1] == signature, reason)


def identifier(content, raw, signer):
    """The one ESSCertIDv2 in the value set of the attribute names this certificate."""
    form = 'certificate identifier form'
    try:
        held = elements(only(content, SEQUENCE, form))
        need(held and held[0][0] == SEQUENCE, form)
        listed = elements(held[0][1])
        need_read(len(held) == 1 and tags(listed) == [SEQUENCE], form, {
            'more-certificate-identifiers': lambda: listed and set(tags(listed)) == {SEQUENCE} and
            tags(held[1:]) in ([], [SEQUENCE])})
        parts = elements(listed[0][1])
        need_read(tags(parts[:1]) != [SEQUENCE], form, {
            'certificate-identifier-hash': lambda: parts[1][0] == OCTETS and
            object_identifier(elements(parts[0][1])[0], form) != SHA256[2:]})
        need(tags(parts) in ([OCTETS], [OCTETS, SEQUENCE]), form)
        name = None
        if len(parts) == 2:
            names, number = pair = elements(parts[1][1])
            need(tags(pair) == [SEQUENCE, INTEGER], form)
            name = only(names[1], 0xa4, form), number[2]
    except (Refused, ValueError) as error:
        raise again(error, form) from None
    need(parts[0][1] == hashlib.sha256(raw).digest(), 'identifier of another certificate')
    need(name in (None, (signer['issuer'], signer['serialNumber'])),
         'name in the certificate identifier')


def generalized_time(content):
    """Returns microseconds since 1970; a smaller part is rounded up."""
    match = re.fullmatch(rb'([0-9]{14})(?:\.([0-9]*[1-9]))?Z', content)
    need(match, 'genTime')
    whole, fraction = match[1].decode(), (match[2] or b'').decode()
    try:
        time = datetime.datetime.strptime(whole, '%Y%m%d%H%M%S')
    except ValueError:
        raise Refused('genTime') from None
    return ((time - EPOCH) // datetime.timedelta(microseconds=1) +
            int(fraction[:6].ljust(6, '0')) + (len(fraction) > 6))


def stated_accuracy(content):
    total, last = 0, -1
    for tag, value, _ in elements(content):
        rank = {INTEGER: 0, 0x80: 1, 0x81: 2}.get(tag, -1)
        need(rank > last, 'accuracy order')
        last = rank
        need(value and not (len(value) > 1 and (value[0] == 0 and value[1] < 0x80 or
                                                value[0] == 0xff and value[1] >= 0x80)),
             'accuracy integer')
        number = int.from_bytes(value, 'big', signed=True)
        need(number >= 0 if rank == 0 else 1 <= number <= 999, 'accuracy range')
        total += number * (1000000, 1000, 1)[rank]
    return total


def tst_info(raw, covered):
    fields = elements(only(raw, SEQUENCE, 'signed content'))
    need(tags(fields[:5]) == [INTEGER, OID, SEQUENCE, INTEGER, 0x18], 'TSTInfo fields')
    rest = fields[5:]
    accuracy = rest.pop(0) if tags(rest[:1]) == [SEQUENCE] else None

    def allowed():
        """The optional fields are in their order, a stated ordering is TRUE, and no extension is critical."""
        held = {tag: content for tag, content, _ in rest}
        need(tags(rest) == [tag for tag in (0x01, INTEGER, 0xa0, 0xa1) if tag in held], 'TSTInfo fields')
        need(held.get(0x01, b'\xff') == b'\xff', 'ordering')
        if 0xa1 in held:
            each = elements(held[0xa1])
            need(each and all(tag == SEQUENCE and tags(elements(content)) == [OID, OCTETS]
                              for tag, content, _ in each), 'extensions')
        return True

    for tag, reason, limit in ((0x01, 'ordering', 'ordering'), (0xa0, 'tsa', 'tsa'), (0xa1, 'extensions', 'extensions')):
        need_read(tag not in tags(rest), reason, {limit: allowed})
    need_read(INTEGER in tags(rest), 'nonce', {'no-nonce': allowed})
    need(tags(rest) == [INTEGER], 'TSTInfo fields')
    need(fields[0][1] == b'\x01', 'TSTInfo version')
    object_identifier(fields[1], 'TSTInfo fields')
    for number in (fields[3], rest[0]):
        whole_number(number[1], 'TSTInfo fields')
    imprint = elements(fields[2][1])
    need(tags(imprint) == [SEQUENCE, OCTETS], 'imprint algorithm')
    need_read(imprint[0][1] == SHA512, 'imprint algorithm', {
        'imprint-algorithm': lambda: imprint[0][1] in (SHA512 + NULL, SHA3_512) and len(imprint[1][1]) == 64})
    need(imprint[1][1] == hashlib.sha512(covered).digest(), 'imprint')
    return {'genTime': fields[4][1].decode('latin1'),
            'genTimeMicros': generalized_time(fields[4][1]),
            'accuracyMicros': None if accuracy is None else stated_accuracy(accuracy[1])}


def token(raw, covered, anchor):
    """Checks one token over the covered bytes under a root certificate."""
    outer = elements(only(raw, SEQUENCE, 'token form'))
    need(tags(outer) == [OID, 0xa0] and outer[0][1] == SIGNED_DATA, 'token form')
    parts = elements(only(outer[1][1], SEQUENCE, 'token form'))
    need(tags(parts[:3]) == [INTEGER, SET, SEQUENCE], 'token form')
    need_read(0xa0 in tags(parts), 'certificates',
              {'no-certificates': lambda: tags(parts[3:]) in ([SET], [0xa1, SET])})
    need_read(0xa1 not in tags(parts), 'CRL field', {'crls': lambda: tags(parts[3:]) == [0xa0, 0xa1, SET]})
    need(tags(parts[3:]) == [0xa0, SET], 'certificates')
    need(parts[0][1] == b'\x03', 'signed data version')
    digest_identifiers(parts[1][1], 'DER structure')
    content = elements(parts[2][1])
    need(tags(content) == [OID, 0xa0] and content[0][1] == TST_INFO, 'token form')
    info = only(content[1][1], OCTETS, 'token form')

    certificates, signers = elements(parts[3][1]), elements(parts[4][1])
    need_read(tags(certificates) == [SEQUENCE], 'certificates', {
        'no-certificates': lambda: not certificates,
        'more-certificates': lambda: len(certificates) > 1 and set(tags(certificates)) == {SEQUENCE}})
    need_read(tags(signers) == [SEQUENCE], 'one signer', {
        'more-signer-infos': lambda: len(signers) > 1 and set(tags(signers)) == {SEQUENCE} and
        len({elements(one)[1][2] for _, one, _ in signers}) == 1})

    fields = elements(signers[0][1])
    usual = [SEQUENCE, 0xa0, SEQUENCE, OCTETS]
    need_read(tags(fields[:2]) == [INTEGER, SEQUENCE], 'signer identifier', {
        'signer-key-identifier': lambda: tags(fields[:2]) == [INTEGER, 0x80] and fields[0][1] == b'\x03' and
        tags(fields[2:]) in (usual, usual + [0xa1])})
    need_read(0xa1 not in tags(fields), 'unsigned attributes',
              {'unsigned-attributes': lambda: tags(fields[2:]) == usual + [0xa1]})
    need(tags(fields[2:]) == usual, 'signer form')
    need(fields[0][1] == b'\x01', 'signer version')
    stated, signing = fields[2][1], fields[4][1]
    suitable = {'digest-algorithm': lambda: signing == ML_DSA_87 and stated in SUITABLE[ML_DSA_87],
                'signature-algorithm': lambda: signing != ML_DSA_87 and stated in SUITABLE.get(signing, ())}
    need_read(stated == SHA512, 'signer algorithm', suitable)
    need_read(signing == ML_DSA_87, 'signature algorithm', suitable)

    signer = token_certificate(certificates[0][2], 'signer certificate form')
    root = token_certificate(anchor, 'root certificate form')
    need(root['signsCertificates'] and signer['issuer'] == root['subject'] and
         valid(root['key'], signer['signed'], signer['signature']), 'certificate chain')
    need(fields[1][1] == signer['issuer'] + signer['serialNumber'], 'signer name')
    attributes = signed_attributes(fields[3][1])
    in_order(fields[3][1], 'attribute order')
    need(attributes.get(CONTENT_TYPE) == b'\x06\x0b' + TST_INFO, 'content type attribute')
    need(attributes.get(MESSAGE_DIGEST) == b'\x04\x40' + hashlib.sha512(info).digest(),
         'message digest')
    first = {'signing-certificate-v1': lambda: SIGNING_CERTIFICATE in attributes}
    need_read(SIGNING_CERTIFICATE_V2 in attributes, 'no certificate identifier', first)
    need_read(SIGNING_CERTIFICATE not in attributes, 'certificate identifier form', first)
    identifier(attributes[SIGNING_CERTIFICATE_V2], certificates[0][2], signer)
    value_counts(attributes, 'attribute values')
    algorithm_protection(attributes, fields[2][1], fields[4][1], 'algorithm protection')
    values_in_order(attributes, 'attribute values', 'attribute order')
    for_timestamping(signer['afterKey'])
    need(valid(signer['key'], b'\x31' + fields[3][2][1:], fields[5][1]), 'token signature')
    return {**tst_info(info, covered), 'validity': [signer['validity'], root['validity']],
            'certificate': certificates[0][2], 'key': (ML_DSA_87, signer['key'])}


def latest_time(result, policy_accuracy=None):
    """The latest creation time, or None if neither the token nor the policy has an accuracy."""
    if policy_accuracy is not None:
        whole = type(policy_accuracy) is int or type(policy_accuracy) is float and policy_accuracy.is_integer()
        if not (whole and policy_accuracy >= 0):
            raise ValueError('a configured accuracy is a nonnegative integer of microseconds')
        policy_accuracy = int(policy_accuracy)
    accuracy = result['accuracyMicros']
    if accuracy is None:
        accuracy = policy_accuracy
    return None if accuracy is None else result['genTimeMicros'] + accuracy


def within_validity(result, policy_accuracy=None):
    """Whether genTime and the latest time are in the validity periods, both ends included."""
    latest = latest_time(result, policy_accuracy)
    return latest is not None and all(
        start <= result['genTimeMicros'] and latest <= end for start, end in result['validity'])


def micros(text):
    """A time in whole seconds of UTC such as 2026-12-02T00:00:00Z, with a year of four digits, in
    microseconds since 1970. Anything else, also what is no text, is a ValueError and no refusal."""
    if not isinstance(text, str) or not re.fullmatch('[0-9]{4}-[0-9]{2}-[0-9]{2}T([0-9]{2}:){2}[0-9]{2}Z', text):
        raise ValueError(f'not a time in whole seconds of UTC: {text!r}')
    if text.startswith('0000'):
        # Python has no year 0000: it is a leap year, 400 years or 146097 days before 0400.
        return micros('0400' + text[4:]) - 146097 * 86400 * 1000000
    time = datetime.datetime.strptime(text, '%Y-%m-%dT%H:%M:%SZ')
    return (time - EPOCH) // datetime.timedelta(microseconds=1)


def from_base64(text):
    return base64.b64decode(text, validate=True)
