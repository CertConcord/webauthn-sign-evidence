"""Reads the ML-DSA-87 timestamp tokens of this package by the text of draft.md.

The section "Form of the timestamp tokens that the tests read" gives the form, and RFC 3161,
RFC 5652 and RFC 5280 the encoding. This is no general verifier: like the test reader it leaves
the policy, the version and serial numbers of a token and the nonce value unread. responses.py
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
SIGNING_CERTIFICATE_V2 = oid('2a864886f70d010910022f')
BASIC_CONSTRAINTS = oid('551d13')
KEY_USAGE = oid('551d0f')
EXTENDED_KEY_USAGE = oid('551d25')
TIMESTAMPING = oid('2b06010505070308')
SHA512 = oid('0609608648016503040203')
ML_DSA_87 = oid('0609608648016503040313')
SEQUENCE, SET, OCTETS, OID, INTEGER, BITS = 0x30, 0x31, 0x04, 0x06, 0x02, 0x03
TRUE = b'\x01\x01\xff'
CERTIFICATE_EXTENSIONS = oid('551d')
ALGORITHM = oid('300b') + ML_DSA_87
PUBLIC_KEY = oid('30820a32') + ALGORITHM + oid('03820a2100')
EPOCH = datetime.datetime(1970, 1, 1)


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


def for_timestamping(after_key):
    """The certificate with these bytes after its public key is one for timestamping."""
    reason = 'certificate purpose'
    try:
        fields = [content for tag, content, _ in elements(after_key) if tag == 0xa3]
        need(len(fields) == 1, reason)
        listed = elements(only(fields[0], SEQUENCE, reason))
        purposes = extension_values(listed, EXTENDED_KEY_USAGE, reason)
        need(len(purposes) == 1 and purposes[0][1], reason)
        need(only(only(purposes[0][0], SEQUENCE, reason), OID, reason) == TIMESTAMPING, reason)
        reason = 'certificate key usage'
        usages = extension_values(listed, KEY_USAGE, reason)
        need(len(usages) <= 1, reason)
        for value, _ in usages:
            bits = only(value, BITS, reason)
            need(len(bits) > 1 and bits[0] < 8, reason)
            need(int.from_bytes(bits[1:], 'big') % (1 << bits[0]) == 0, reason)
            need(bits[1] >= 0x40, reason)  # One of the first two bits is set.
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
            need(value and string in (0x0c, 0x13), reason)
            if string == 0x0c:
                value.decode('utf-8')
            else:
                need(re.fullmatch(rb"[A-Za-z0-9 '()+,\-./:=?]+", value), reason)


def may_sign_certificates(content, reason):
    """Checks the extensions; tells if they are those of a CA that may sign certificates."""
    listed = elements(only(content, SEQUENCE, reason))
    need(listed, reason)
    values = {}
    for tag, extension, _ in listed:
        need(tag == SEQUENCE, reason)
        kind, *rest = elements(extension)
        identifier = object_identifier(kind, reason)
        need(identifier not in values, reason)
        if len(rest) == 2:
            need(rest.pop(0)[2] == TRUE, reason)
        need(tags(rest) == [OCTETS], reason)
        need(identifier in (BASIC_CONSTRAINTS, KEY_USAGE, EXTENDED_KEY_USAGE) or
             not identifier.startswith(CERTIFICATE_EXTENSIONS), reason)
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
        need(any(usage), reason)
    if EXTENDED_KEY_USAGE in values:
        purposes = elements(only(values[EXTENDED_KEY_USAGE], SEQUENCE, reason))
        need(purposes, reason)
        for purpose in purposes:
            object_identifier(purpose, reason)
    return is_ca and (usage is None or usage[0] & 4 != 0)


def token_certificate(raw, reason):
    """One of the two certificates of an ML-DSA-87 token, in the form that the draft gives."""
    try:
        parts = elements(only(raw, SEQUENCE, reason))
        need(tags(parts) == [SEQUENCE, SEQUENCE, BITS] and parts[1][2] == ALGORITHM and
             parts[2][1][:1] == b'\0', reason)
        fields = elements(parts[0][1])
        need(tags(fields[:7]) == [0xa0, INTEGER, SEQUENCE, SEQUENCE, SEQUENCE, SEQUENCE, SEQUENCE],
             reason)
        version, number, inner, issuer, period, subject, key = (field[2] for field in fields[:7])
        need(version == oid('a003020102') and inner == ALGORITHM, reason)
        whole_number(fields[1][1], reason)
        certificate_name(issuer, reason)
        certificate_name(subject, reason)
        times = elements(fields[4][1])
        need(len(times) == 2, reason)
        validity = [certificate_time(tag, content) for tag, content, _ in times]
        need(all(tag == 0x17 or content >= b'2050' for tag, content, _ in times), reason)
        need(key.startswith(PUBLIC_KEY), reason)
        others = {tag: content for tag, content, _ in fields[7:]}
        need(tags(fields[7:]) == [tag for tag in (0x81, 0x82, 0xa3) if tag in others], reason)
        for tag in (0x81, 0x82):
            if tag in others:
                bits(others[tag], reason)
        signs = 0xa3 in others and may_sign_certificates(others[0xa3], reason)
    except (Refused, ValueError):
        raise Refused(reason) from None
    return {'signed': parts[0][2], 'signature': parts[2][1][1:], 'issuer': issuer,
            'subject': subject, 'serialNumber': number, 'validity': validity,
            'key': key[len(PUBLIC_KEY):], 'afterKey': b''.join(field[2] for field in fields[7:]),
            'signsCertificates': signs}


def valid(key, message, signature):
    return signature_valid('ml-dsa-87', key, message, signature)


def signed_attributes(content):
    found = {}
    for tag, attribute, _ in elements(content):
        need(tag == SEQUENCE, 'attribute form')
        parts = elements(attribute)
        need(tags(parts) == [OID, SET], 'attribute form')
        need(parts[0][1] not in found, 'repeated attribute')
        found[parts[0][1]] = parts[1][1]
    return found


def identifier(content, raw, signer):
    """The one ESSCertIDv2 in the value set of the attribute names this certificate."""
    form = 'certificate identifier form'
    try:
        listed = only(only(content, SEQUENCE, form), SEQUENCE, form)
        parts = elements(only(listed, SEQUENCE, form))
        need(tags(parts) in ([OCTETS], [OCTETS, SEQUENCE]), form)
        name = None
        if len(parts) == 2:
            names, number = pair = elements(parts[1][1])
            need(tags(pair) == [SEQUENCE, INTEGER], form)
            name = only(names[1], 0xa4, form), number[2]
    except (Refused, ValueError):
        raise Refused(form) from None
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
    need(tags(rest[:1]) != [0x01], 'ordering')
    need(tags(rest[:1]) == [INTEGER], 'nonce')
    need(0xa0 not in tags(rest), 'tsa')
    need(0xa1 not in tags(rest), 'extensions')
    need(len(rest) == 1, 'TSTInfo fields')
    imprint = elements(fields[2][1])
    need(tags(imprint) == [SEQUENCE, OCTETS] and imprint[0][1] == SHA512, 'imprint algorithm')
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
    need(0xa1 not in tags(parts), 'CRL field')
    need(tags(parts[3:]) == [0xa0, SET], 'certificates')
    content = elements(parts[2][1])
    need(tags(content) == [OID, 0xa0] and content[0][1] == TST_INFO, 'token form')
    info = only(content[1][1], OCTETS, 'token form')

    certificates, signers = elements(parts[3][1]), elements(parts[4][1])
    need(tags(certificates) == [SEQUENCE], 'certificates')
    need(tags(signers) == [SEQUENCE], 'one signer')
    signer = token_certificate(certificates[0][2], 'signer certificate form')
    root = token_certificate(anchor, 'root certificate form')
    need(root['signsCertificates'] and signer['issuer'] == root['subject'] and
         valid(root['key'], signer['signed'], signer['signature']), 'certificate chain')

    fields = elements(signers[0][1])
    need(tags(fields[:2]) == [INTEGER, SEQUENCE], 'signer identifier')
    need(0xa1 not in tags(fields), 'unsigned attributes')
    need(tags(fields[2:]) == [SEQUENCE, 0xa0, SEQUENCE, OCTETS], 'signer form')
    need(fields[2][1] == SHA512, 'signer algorithm')
    need(fields[4][1] == ML_DSA_87, 'signature algorithm')
    need(fields[1][1] == signer['issuer'] + signer['serialNumber'], 'signer name')
    attributes = signed_attributes(fields[3][1])
    need(attributes.get(CONTENT_TYPE) == b'\x06\x0b' + TST_INFO, 'content type attribute')
    need(attributes.get(MESSAGE_DIGEST) == b'\x04\x40' + hashlib.sha512(info).digest(),
         'message digest')
    need(SIGNING_CERTIFICATE_V2 in attributes, 'no certificate identifier')
    need(SIGNING_CERTIFICATE not in attributes, 'certificate identifier form')
    identifier(attributes[SIGNING_CERTIFICATE_V2], certificates[0][2], signer)
    for_timestamping(signer['afterKey'])
    need(valid(signer['key'], b'\x31' + fields[3][2][1:], fields[5][1]), 'token signature')
    return {**tst_info(info, covered), 'validity': [signer['validity'], root['validity']],
            'certificate': certificates[0][2], 'key': (ML_DSA_87, signer['key'])}


def latest_time(result, policy_accuracy=None):
    """The latest creation time, or None if neither the token nor the policy has an accuracy."""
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
    """A time such as 2026-12-02T00:00:00Z in microseconds since 1970."""
    time = datetime.datetime.strptime(text, '%Y-%m-%dT%H:%M:%SZ')
    return (time - EPOCH) // datetime.timedelta(microseconds=1)


def from_base64(text):
    return base64.b64decode(text, validate=True)
