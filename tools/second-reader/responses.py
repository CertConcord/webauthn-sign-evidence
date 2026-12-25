"""Reads the RSA timestamp responses of this package by the text of draft.md.

The section "Form of the RSA timestamp responses" gives the rules and their order. Python
verifies the RSA signatures itself: RSASSA-PKCS1-v1_5 with SHA-256 of RFC 8017. This is no
general verifier.
"""
import hashlib

import tokens
from reader import Refused, need
from tokens import INTEGER, OCTETS, OID, SEQUENCE, SET, elements, oid

SHA256 = oid('0609608648016503040201')
NULL = oid('0500')
RSA = oid('06092a864886f70d010101') + NULL
SHA256_WITH_RSA = oid('06092a864886f70d01010b') + NULL
SIGNING_CERTIFICATE = oid('2a864886f70d010910020c')
GENERALIZED_TIME, BOOLEAN, CONTEXT_0 = 0x18, 0x01, 0xa0


def parts(raw, reason, *shapes):
    """The elements of raw, whose tags must be one of the shapes."""
    try:
        found = elements(raw)
    except Refused:
        raise Refused(reason) from None
    need(tuple(tokens.tags(found)) in shapes, reason)
    return found


def rsa_valid(key, message, signature):
    modulus, exponent = (int.from_bytes(part[1], 'big')
                         for part in elements(tokens.only(key, SEQUENCE, 'RSA key')))
    size = (modulus.bit_length() + 7) // 8
    if len(signature) != size or int.from_bytes(signature, 'big') >= modulus:
        return False
    hashed = oid('3031300d') + SHA256 + NULL + oid('0420') + hashlib.sha256(message).digest()
    padded = b'\x00\x01' + b'\xff' * (size - 3 - len(hashed)) + b'\x00' + hashed
    return pow(int.from_bytes(signature, 'big'), exponent, modulus) == int.from_bytes(padded, 'big')


def signed_fields(raw, reason):
    """The signed fields of a certificate without its version, at least up to the public key."""
    content = parts(raw, reason, (SEQUENCE,))[0][1]
    try:
        first, *_ = elements(content)
        fields = elements(first[1])
    except (Refused, ValueError):
        raise Refused(reason) from None
    if fields and fields[0][0] == CONTEXT_0:
        fields = fields[1:]
    need(len(fields) >= 6, reason)
    return fields


def issued(raw, root, reason):
    """The certificate, which the root has issued."""
    try:
        _, _, signature = parts(tokens.only(raw, SEQUENCE, reason), reason,
                                (SEQUENCE, SEQUENCE, tokens.BITS))
        signer = tokens.certificate(raw)
        need(signature[1][:1] == b'\x00' and root['ca'] and signer['issuer'] == root['subject'] and
             root['algorithm'] == signer['algorithm'] == RSA and
             signer['signatureAlgorithm'] == SHA256_WITH_RSA and
             rsa_valid(root['key'], signer['signed'], signer['signature']), reason)
    except (Refused, ValueError, IndexError):
        raise Refused(reason) from None
    return signer


def signed_attributes(raw, reason):
    """The content of the value set of each attribute."""
    try:
        found = elements(raw)
    except Refused:
        raise Refused(reason) from None
    values = {}
    for tag, content, _ in found:
        need(tag == SEQUENCE, reason)
        kind, held = parts(content, reason, (OID, SET))
        need(kind[1] not in values, reason)
        values[kind[1]] = held[1]
    return values


def response(raw, request, covered, anchor):
    reply = parts(raw, 'response form', (SEQUENCE,))[0][1]
    info, *token = parts(reply, 'response form', (SEQUENCE,), (SEQUENCE, SEQUENCE))
    status = parts(info[1], 'response form', (INTEGER,), (INTEGER, SEQUENCE))[0][1]
    need(status and not (len(status) > 1 and (status[0], status[1] >> 7) in ((0, 0), (0xff, 1))),
         'response form')
    need(status in (b'\x00', b'\x01'), 'response status')
    need(token, 'response without a token')

    form = 'RSA token form'
    kind, wrapped = parts(token[0][1], form, (OID, CONTEXT_0))
    signed = parts(wrapped[1], form, (SEQUENCE,))[0][1]
    _, _, encapsulated, certificates, signers = parts(
        signed, form, (INTEGER, SET, SEQUENCE, CONTEXT_0, SET))
    content_type, content = parts(encapsulated[1], form, (OID, CONTEXT_0))
    need(kind[1] == tokens.SIGNED_DATA and content_type[1] == tokens.TST_INFO, form)
    content = parts(content[1], form, (OCTETS,))[0][1]
    embedded = parts(certificates[1], form, (SEQUENCE,))[0][2]
    fields = signed_fields(embedded, form)
    signer_info = parts(signers[1], form, (SEQUENCE,))[0][1]
    _, name, hashing, attributes, signing, signature = parts(
        signer_info, form, (INTEGER, SEQUENCE, SEQUENCE, CONTEXT_0, SEQUENCE, OCTETS))

    need(hashing[1] in (SHA256, SHA256 + NULL) and signing[1] == RSA, 'RSA signer algorithm')
    need(name[1] == fields[2][2] + fields[0][2], 'RSA signer name')
    try:
        tokens.for_timestamping(b''.join(field[2] for field in fields[6:]))
    except Refused:
        raise Refused('RSA certificate purpose') from None
    root = tokens.certificate(anchor)
    signer = issued(embedded, root, 'RSA certificate chain')

    value = signed_attributes(attributes[1], 'RSA signed attributes')
    need(value.get(tokens.CONTENT_TYPE) == b'\x06\x0b' + tokens.TST_INFO and
         tokens.MESSAGE_DIGEST in value, 'RSA signed attributes')
    need(value[tokens.MESSAGE_DIGEST] == b'\x04\x20' + hashlib.sha256(content).digest(),
         'RSA message digest')
    need(value.get(SIGNING_CERTIFICATE) ==
         oid('301a301830160414') + hashlib.sha1(embedded).digest(), 'RSA certificate identifier')
    need(rsa_valid(signer['key'], b'\x31' + attributes[2][1:], signature[1]), 'RSA signature')

    before = (INTEGER, OID, SEQUENCE, INTEGER, GENERALIZED_TIME, SEQUENCE, BOOLEAN)
    info = parts(parts(content, form, (SEQUENCE,))[0][1], form,
                 (*before, CONTEXT_0), (*before, INTEGER, CONTEXT_0))
    need(info[5][1] == oid('020101'), form)
    nonce = info[7][2] if len(info) == 9 else None
    imprint = oid('300d') + SHA256 + NULL + b'\x04\x20' + hashlib.sha256(covered).digest()
    need(info[2][1] == imprint, 'RSA imprint')

    asked = {tag: whole for tag, _, whole in check_request(request)}
    need(asked[SEQUENCE] == info[2][2], 'imprint of the request')
    need(asked.get('nonce') in (None, nonce), 'nonce of the request')
    need(asked.get(OID) in (None, info[1][2]), 'policy of the request')
    created = tokens.generalized_time(info[4][1])
    return {'genTimeMicros': created, 'latest': created + 1000000, 'certificate': embedded,
            'key': (signer['algorithm'], signer['key']),
            'ends': [signer['validity'][1], root['validity'][1]]}


def check_request(raw):
    """Its imprint, and its policy and nonce if it has them."""
    form = 'request form'
    fields = parts(parts(raw, form, (SEQUENCE,))[0][1], form, *(
        (INTEGER, SEQUENCE, *policy, *nonce, BOOLEAN)
        for policy in ((), (OID,)) for nonce in ((), (INTEGER,))))
    version, *rest, wish = fields
    need(version[1] == b'\x01' and wish[1] == b'\xff', form)
    return [('nonce', *field[1:]) if field[0] == INTEGER else field for field in rest]
