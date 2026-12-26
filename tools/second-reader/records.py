"""Reads the JSON records that tokens and log entries cover, by the text of draft.md.

The section "Form of a covered JSON record" gives the rules and the members of the records.
"""
import base64
import json
import re

from reader import Refused, check_depth, need


def unique(pairs):
    names = [name for name, _ in pairs]
    need(len(set(names)) == len(names), 'repeated name in a record')
    return dict(pairs)


def no_constant(_):
    raise ValueError('NaN and Infinity are no JSON')


def covered_record(raw):
    try:
        text = raw.decode('utf-8')
    except UnicodeDecodeError:
        raise Refused('UTF-8 of a record') from None
    need(not text.startswith('\ufeff'), 'start of a record')
    check_depth(text)
    try:  # No caller uses a number, and int() has a limit on the digits.
        value = json.loads(text, object_pairs_hook=unique,
                           parse_constant=no_constant, parse_int=float)
    except ValueError:
        raise Refused('JSON of a record') from None
    need(isinstance(value, dict), 'object of a record')
    return value


def hex_value(value):
    need(isinstance(value, str) and re.fullmatch(r'([0-9a-f]{2})+', value), 'hex in a record')
    return value


def base64_value(value):
    try:
        raw = base64.b64decode(value, validate=True)
    except (TypeError, ValueError):
        raise Refused('base64 in a record') from None
    need(raw and base64.b64encode(raw).decode() == value, 'base64 in a record')
    return raw


def with_format(raw, name):
    record = covered_record(raw)
    need(record.get('format') == name, 'format of a record')
    return record


def operation_record(raw):
    """The signature, the public key and the signed content, in hex."""
    record = covered_record(raw)
    key, signed = (value if isinstance(value, dict) else {} for value in
                   (record.get('keyGeneration'), record.get('signingOperation')))
    return [hex_value(signed.get('signatureHex')), hex_value(key.get('cosePublicKeyHex')),
            hex_value(signed.get('tbsHex'))]


def renewal_record(raw):
    """The outer snapshot, the RSA root and the JWS key, which can be absent."""
    record = with_format(raw, 'synthetic-first-token-renewal-record-v1')
    names = ['outerSnapshotBase64', 'timestampRootCertificateDerBase64']
    if 'jwsPublicKeySpkiDerBase64' in record:
        names.append('jwsPublicKeySpkiDerBase64')
    return [base64_value(record.get(name)) for name in names]


def checkpoint_record(raw, form='synthetic-log-checkpoint-record-v1'):
    """The log key in hex and the checkpoint notes."""
    record = with_format(raw, form)
    notes = record.get('checkpointNotesBase64')
    need(isinstance(notes, list), 'array in a record')
    return [hex_value(record.get('publicKeyRawHex')),
            *map(base64_value, notes)]


def token_renewal_record(raw):
    """The renewed token and the root certificate under which it is verified."""
    record = with_format(raw, 'synthetic-token-renewal-record-v1')
    return [base64_value(record.get(name))
            for name in ('tokenDerBase64', 'rootCertificateDerBase64')]
