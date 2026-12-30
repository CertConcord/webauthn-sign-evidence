"""A second reader of the synthetic formats of this package.

It follows the text of draft.md, the C2SP documents, RFC 8949 and RFC 9162, and calls no
module of reference/. The same author wrote both, so equal results are no proof of
interoperability. Node.js verifies the ML-DSA-87 signatures through verify.mjs, and ed25519.py
holds the rules for Ed25519.

tokens.py reads the ML-DSA-87 timestamp tokens. Nothing here reads RSA tokens or the
conditional args model. A refusal raises Refused with a short reason.
"""
import base64
import hashlib
import json
import re
import struct
import subprocess
from pathlib import Path

import ed25519

SAFE = 2 ** 53 - 1
LIMIT = 131072
WHITE_SPACE = {*range(9, 14), 0x20, 0x85, 0xA0, 0x1680, *range(0x2000, 0x200B), 0x2028, 0x2029,
               0x202F, 0x205F, 0x3000}
ML_DSA_TYPE = b'\xffcertconcord/tlog-ml-dsa-87/v1'
OUTER_NAMES = ['format', 'compactJwsBase64', 'timestampRequestDerBase64',
               'timestampResponseDerBase64', 'unverifiedLogArtifactBase64']
ARTIFACT_NAMES = ['format', 'entryIndex', 'checkpointNoteBase64', 'entryBundleBase64',
                  'levelZeroTileBase64', 'inclusionPathHex', 'consistencyPathHex']


class Refused(Exception):
    pass


def need(condition, reason):
    if not condition:
        raise Refused(reason)


def is_integer(value):
    return type(value) is int or (type(value) is float and value.is_integer())


def from_base64(text, reason='base64', empty=False):
    need(isinstance(text, str), reason)
    try:
        raw = base64.b64decode(text.encode('ascii'), validate=True)
    except ValueError:
        raise Refused(reason) from None
    need((raw or empty) and base64.b64encode(raw).decode() == text, reason)
    return raw


def from_hex(text, size, reason):
    need(isinstance(text, str) and re.fullmatch('[0-9a-f]{%d}' % (2 * size), text), reason)
    return bytes.fromhex(text)


# Signatures

_node = None


def signature_valid(algorithm, key, message, signature):
    if algorithm == 'ed25519':
        return ed25519.valid(key, message, signature)
    global _node
    if _node is None:
        _node = subprocess.Popen(['node', str(Path(__file__).with_name('verify.mjs'))],
                                 stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    _node.stdin.write(json.dumps({'keyHex': key.hex(), 'messageHex': message.hex(),
                                  'signatureHex': signature.hex()}) + '\n')
    _node.stdin.flush()
    answer = _node.stdout.readline().strip()
    if answer not in ('true', 'false'):
        raise RuntimeError('verify.mjs gave no result')
    return answer == 'true'


def close():
    global _node
    if _node is not None:
        _node.stdin.close()
        _node.wait()
        _node.stdout.close()
        _node = None


def ed25519_key(raw):
    """The check that a public key passes before a signature check."""
    need(len(raw) == 32, 'key length')
    refusal = ed25519.key_refusal(raw)
    need(refusal is None, refusal)


COSE_KEY = bytes.fromhex('a4010103272006215820')


def operation_signature(cose_key, signed, signature):
    """Whether the signature of an operation record is valid, for the three values in hex."""
    need(isinstance(cose_key, str) and len(cose_key) == 2 * (len(COSE_KEY) + 32), 'COSE key form')
    key, signed, signature = (from_hex_text(text) for text in (cose_key, signed, signature))
    need(key.startswith(COSE_KEY), 'COSE key form')
    ed25519_key(key[len(COSE_KEY):])
    return len(signature) == 64 and signature_valid('ed25519', key[len(COSE_KEY):], signed, signature)


def from_hex_text(text):
    need(isinstance(text, str) and re.fullmatch('(?:[0-9a-f]{2})+', text), 'hex')
    return bytes.fromhex(text)


# Checkpoints

def checkpoint(note, policy):
    """Returns the size, the root and the ML-DSA-87 timestamp, or None for Ed25519."""
    need(0 < len(note) <= LIMIT, 'note size')
    try:
        text = note.decode('utf-8')
    except UnicodeDecodeError:
        raise Refused('note UTF-8') from None
    need(not any(ord(c) < 0x20 and c != '\n' for c in text), 'control character')
    need(text.endswith('\n') and '\n\n' in text, 'note form')
    split = text.rindex('\n\n')
    body, lines = text[:split + 1], text[split + 2:-1].split('\n')
    need(len(lines) <= 16, 'signature count')
    head = body[:-1].split('\n')
    need(len(head) >= 3 and all(head), 'text lines')
    origin, size_text, root_text = head[:3]
    need(origin == policy['origin'], 'origin')
    need(re.fullmatch('0|[1-9][0-9]*', size_text), 'size form')
    need(len(size_text) <= len(str(SAFE)), 'size range')  # int() has a limit on the digits.
    size = int(size_text)
    need(1 <= size <= SAFE, 'size range')
    root = from_base64(root_text, 'root base64')
    need(len(root) == 32, 'root length')

    ml_dsa = policy.get('signatureScheme') == 'ml-dsa-87'
    key_id = from_hex(policy.get('keyIdHex'), 4, 'key ID')
    key = from_hex(policy.get('publicKeyRawHex'), 2592 if ml_dsa else 32, 'key')
    if ml_dsa:
        need(policy['keyName'] == origin, 'key name')
        need(len(origin.encode()) <= 255, 'origin length')
        derived = hashlib.sha256(origin.encode() + b'\n' + ML_DSA_TYPE + key).digest()[:4]
        need(derived == key_id, 'derived key ID')
    else:
        ed25519_key(key)
    seen, trusted, timestamp = set(), False, None
    for line in lines:
        need(line.startswith('\u2014 ') and line.count(' ') == 2, 'signature line')
        name, value = line[2:].split(' ')
        need(name and '+' not in name and not any(ord(c) in WHITE_SPACE for c in name),
             'key name form')
        need(re.fullmatch('[A-Za-z0-9+/]+={0,2}', value), 'signature line')
        signature = from_base64(value, 'signature base64')
        need(len(signature) >= 4, 'signature length')
        need((name, signature[:4]) not in seen, 'repeated signature')
        seen.add((name, signature[:4]))
        if name != policy['keyName'] or signature[:4] != key_id:
            continue
        if not ml_dsa:
            need(len(signature) == 68, 'signature length')
            need(signature_valid('ed25519', key, body.encode(), signature[4:]), 'signature')
        elif len(head) != 3:
            continue
        else:
            need(len(signature) == 4 + 8 + 4627, 'signature length')
            timestamp = int.from_bytes(signature[4:12], 'big')
            need(timestamp != 0, 'timestamp zero')
            need(timestamp <= policy['at'] + policy.get('maxFutureSkew', 30), 'timestamp future')
            name_field = bytes([len(origin.encode())]) + origin.encode()
            message = (b'subtree/v1\n\0' + name_field + struct.pack('>Q', timestamp) + name_field +
                       struct.pack('>QQ', 0, size) + root)
            need(signature_valid('ml-dsa-87', key, message, signature[12:]), 'signature')
        trusted = True
    need(trusted, 'no trusted signature')
    return size, root, timestamp


# Merkle trees

def leaf_hash(entry):
    return hashlib.sha256(b'\0' + entry).digest()


def node_hash(left, right):
    return hashlib.sha256(b'\1' + left + right).digest()


def tree_hash(hashes):
    if len(hashes) == 1:
        return hashes[0]
    split = 1
    while 2 * split < len(hashes):
        split *= 2
    return node_hash(tree_hash(hashes[:split]), tree_hash(hashes[split:]))


def path_nodes(path):
    need(isinstance(path, list), 'path node')
    return [from_hex(value, 32, 'path node') for value in path]


def inclusion_root(value, index, size, path):
    """RFC 9162 section 2.1.3.2."""
    fn, sn = index, size - 1
    for sibling in path:
        need(sn != 0, 'inclusion path length')
        if fn & 1 or fn == sn:
            value = node_hash(sibling, value)
            while not fn & 1 and fn:
                fn, sn = fn >> 1, sn >> 1
        else:
            value = node_hash(value, sibling)
        fn, sn = fn >> 1, sn >> 1
    need(sn == 0, 'inclusion path length')
    return value


def check_consistency(old_size, old_root, size, root, path):
    """RFC 9162 section 2.1.4.2, and the rule of the draft for two equal sizes."""
    if old_size == size:
        need(not path, 'consistency path length')
        need(old_root == root, 'consistency')
        return
    need(path, 'consistency path length')
    if old_size & (old_size - 1) == 0:
        path = [old_root, *path]
    fn, sn = old_size - 1, size - 1
    while fn & 1:
        fn, sn = fn >> 1, sn >> 1
    old = new = path[0]
    for value in path[1:]:
        need(sn != 0, 'consistency path length')
        if fn & 1 or fn == sn:
            old, new = node_hash(value, old), node_hash(value, new)
            while not fn & 1 and fn:
                fn, sn = fn >> 1, sn >> 1
        else:
            new = node_hash(new, value)
        fn, sn = fn >> 1, sn >> 1
    need(sn == 0, 'consistency path length')
    need(old == old_root and new == root, 'consistency')


# Log proofs

def log_entry(jws):
    need(jws and all(byte < 0x80 for byte in jws), 'JWS bytes')
    return b'CCWSL1\0' + hashlib.sha256(jws).digest()


def record_entry(record):
    need(1 <= len(record) <= LIMIT, 'record size')
    return b'CCWRL1\0' + hashlib.sha256(record).digest()


def split_bundle(bundle):
    entries = []
    while bundle:
        need(len(bundle) >= 2, 'entry length field')
        end = 2 + int.from_bytes(bundle[:2], 'big')
        need(len(bundle) >= end, 'entry')
        entries.append(bundle[2:end])
        bundle = bundle[end:]
    return entries


def check_inputs(proof, policy):
    need(isinstance(proof, dict) and isinstance(policy, dict), 'proof and policy')
    need(isinstance(policy.get('origin'), str) and isinstance(policy.get('keyName'), str),
         'proof and policy')
    need(policy.get('signatureScheme', 'ed25519-external') in ('ed25519-external', 'ml-dsa-87'),
         'log scheme')
    if policy.get('signatureScheme') == 'ml-dsa-87':
        for name, default in (('at', None), ('maxFutureSkew', 30)):
            value = policy.get(name, default)
            need(is_integer(value) and 0 <= value <= SAFE, name)


def check_entry(entry, logged, proof, size, root):
    """The entry, the bundle, the tile and the inclusion path."""
    index = proof['entryIndex']
    need(is_integer(index) and 0 <= index < size, 'entry index')
    index = int(index)
    first = index - index % 256
    width = min(256, size - first)
    entries = split_bundle(proof['entryBundle'])
    need(len(entries) == width, 'entry count')
    tile = proof['levelZeroTile']
    need(len(tile) == 32 * width, 'tile length')
    hashes = [tile[at:at + 32] for at in range(0, len(tile), 32)]
    need([leaf_hash(entry) for entry in entries] == hashes, 'tile content')
    need(entries[index - first] == entry(logged), 'entry of the JWS')
    path = path_nodes(proof['inclusionPathHex'])
    leaf_root = inclusion_root(hashes[index - first], index, size, path)
    # The lower nodes lie inside the tile. The upper nodes start at the root of the tile.
    lower, fn, sn = 0, index - first, width - 1
    while sn:
        lower += bool(fn & 1 or fn != sn)
        fn, sn = fn >> 1, sn >> 1
    if size < 256:
        lower = len(path)
    tile_root = inclusion_root(tree_hash(hashes), first // 256, (size + 255) // 256, path[lower:])
    need(tile_root == root, 'root from the tile')
    need(leaf_root == root, 'root from the entry')
    return index


def log_proof(logged, proof, policy, previous_note, entry=log_entry):
    check_inputs(proof, policy)
    old_size, old_root, old_time = checkpoint(previous_note, policy)
    size, root, time = checkpoint(proof['checkpointNote'], policy)
    need(old_size <= size, 'previous checkpoint is larger')
    if old_time is not None and old_size < size:
        need(old_time <= time, 'checkpoint order')
    index = check_entry(entry, logged, proof, size, root)
    check_consistency(old_size, old_root, size, root, path_nodes(proof['consistencyPathHex']))
    return {'index': index, 'from': (old_size, old_time, previous_note),
            'to': (size, time, proof['checkpointNote']), 'key': policy['publicKeyRawHex']}


def older_log_proof(logged, proof, path, policy, accepted_note, entry=log_entry):
    check_inputs(proof, policy)
    accepted_size, accepted_root, accepted_time = checkpoint(accepted_note, policy)
    size, root, time = checkpoint(proof['checkpointNote'], policy)
    need(size < accepted_size, 'accepted checkpoint is not larger')
    if time is not None:
        need(time <= accepted_time, 'checkpoint order')
    index = check_entry(entry, logged, proof, size, root)
    check_consistency(size, root, accepted_size, accepted_root, path_nodes(path))
    return {'index': index, 'from': (size, time, proof['checkpointNote']),
            'to': (accepted_size, accepted_time, accepted_note), 'key': policy['publicKeyRawHex']}


def key_change(before, after):
    """Takes the results of the step of the old key and of the step of the new key."""
    need(None not in (before['to'][1], after['from'][1]), 'step without a time')
    need(before['key'] != after['key'], 'same key')
    need(before['to'][2] == after['from'][2], 'common checkpoint')
    for old_size, old_time, _ in (before['from'], before['to']):
        for size, time, _ in (after['from'], after['to']):
            need(old_size >= size or old_time <= time, 'order across the keys')
    return {'oldKey': before, 'newKey': after}


# Records

MARK = re.compile(r'["\[\]{}]')


def check_depth(text):
    """At most 64 levels, counted before the text is parsed, as the draft says."""
    depth, at = 0, 0
    while found := MARK.search(text, at):
        at = found.end()
        if found[0] == '"':
            while (at := text.find('"', at) + 1) and escaped(text, at - 1):
                pass
            if not at:
                return
        else:
            depth += 1 if found[0] in '[{' else -1
            need(depth <= 64, 'depth of a document')


def escaped(text, at):
    first = at
    while text[first - 1] == '\\':
        first -= 1
    return (at - first) % 2 == 1


def json_object(raw):
    def unique(pairs):
        need(len({name for name, _ in pairs}) == len(pairs), 'repeated name')
        return dict(pairs)
    try:
        text = raw.decode('utf-8')
        check_depth(text)
        value = json.loads(text, object_pairs_hook=unique)
    except ValueError:
        raise Refused('JSON') from None
    need(isinstance(value, dict), 'JSON object')
    return value


def proof_artifact(raw, names=ARTIFACT_NAMES):
    need(0 < len(raw) <= LIMIT, 'artifact size')
    value = json_object(raw)
    need(list(value) == names, 'artifact names')
    need(value['format'] == 'synthetic-one-partial-tile-proof-v1', 'artifact format')
    need(type(value['entryIndex']) is int and 0 <= value['entryIndex'] <= SAFE, 'artifact index')
    # JSON.stringify writes a surrogate without its other half as an escape.
    rendered = re.sub('[\ud800-\udfff]', lambda half: f'\\u{ord(half[0]):04x}',
                      json.dumps(value, separators=(',', ':'), ensure_ascii=False))
    need(rendered.encode() == raw, 'artifact rendering')
    path_nodes(value['inclusionPathHex'])
    path_nodes(value['consistencyPathHex'])
    return {'entryIndex': value['entryIndex'],
            'checkpointNote': from_base64(value['checkpointNoteBase64'], empty=True),
            'entryBundle': from_base64(value['entryBundleBase64'], empty=True),
            'levelZeroTile': from_base64(value['levelZeroTileBase64'], empty=True),
            'inclusionPathHex': value['inclusionPathHex'],
            'consistencyPathHex': value['consistencyPathHex']}


def outer_record(raw, names=OUTER_NAMES):
    value = json_object(raw)
    need(sorted(value) == sorted(names), 'record names')
    need(value['format'] == 'synthetic-outer-evidence-byte-record-v1', 'record format')
    jws, request = (from_base64(value[name]) for name in names[1:3])
    response, log = (None if value[name] is None else from_base64(value[name])
                     for name in names[3:])
    need(log is None or response is not None, 'log without response')
    return jws, request, response, log


def later_record(raw):
    need(raw[:4] == b'CCS2', 'later format')
    fields, at = [], 4
    for _ in range(3):
        need(len(raw) - at >= 4, 'later length field')
        size = int.from_bytes(raw[at:at + 4], 'big')
        need(len(raw) - at - 4 >= size, 'later field')
        fields.append(raw[at + 4:at + 4 + size])
        at += 4 + size
    need(at == len(raw), 'later end')
    snapshot, request, response = fields
    need(snapshot, 'later snapshot')
    need(request or not response, 'later request')
    _, _, first_response, log = outer_record(snapshot)
    need(first_response is not None and log is not None, 'later snapshot fields')
    return fields


# CBOR maps

def cbor_head(raw, at):
    need(at < len(raw), 'CBOR end')
    major, low = raw[at] >> 5, raw[at] & 31
    if low < 24:
        return major, low, at + 1
    need(low <= 27, 'CBOR argument')
    size = 1 << (low - 24)
    need(len(raw) >= at + 1 + size, 'CBOR end')
    value = int.from_bytes(raw[at + 1:at + 1 + size], 'big')
    need(value >= (24 if size == 1 else 1 << (4 * size)), 'CBOR shortest form')
    return major, value, at + 1 + size


def byte_string(raw, at):
    need(at < len(raw), 'CBOR end')
    need(raw[at] >> 5 == 2, 'byte string type')
    _, size, start = cbor_head(raw, at)
    need(size <= 65535, 'byte string type')
    need(start + size <= len(raw), 'byte string content')
    return raw[start:start + size], start + size


def map_key(raw, at, expected):
    need(at < len(raw) and raw[at] == expected, 'map key')
    return at + 1


def sign_request(raw, framing=False):
    need(raw and raw[0] in ((0xa2, 0xa3, 0xa4) if framing else (0xa2, 0xa3)), 'map size')
    handle, at = byte_string(raw, map_key(raw, 1, 2))
    _, at = byte_string(raw, map_key(raw, at, 6))
    left = raw[0] - 0xa2
    if framing and left and at < len(raw) and raw[at] == 7:
        _, at = byte_string(raw, at + 1)
        left -= 1
    if left:
        at = map_key(raw, at, 8)
        need(at < len(raw) and raw[at] == 0xf5, 'support request')
        at, left = at + 1, left - 1
    need(not left and at == len(raw), 'map end')
    return handle


def support_item(raw, at, depth=0):
    need(at < len(raw), 'CBOR end')
    if raw[at] in (0xf4, 0xf5):
        return raw[at] == 0xf5, at + 1
    need(raw[at] >> 5 in (0, 1, 4), 'support type')
    major, value, at = cbor_head(raw, at)
    if major == 4:
        need(depth < 2 and value <= 64, 'support array')
        items = []
        for _ in range(value):
            item, at = support_item(raw, at, depth + 1)
            items.append(item)
        return items, at
    value = value if major == 0 else -1 - value
    need(abs(value) <= SAFE, 'support integer')
    return value, at


def sign_response(raw):
    need(raw and raw[0] in (0xa1, 0xa2), 'map size')
    _, at = byte_string(raw, map_key(raw, 1, 6))
    support = None
    if raw[0] == 0xa2:
        support, at = support_item(raw, map_key(raw, at, 8))
        need(isinstance(support, list), 'support list')
        supported_pairs(support)
    need(at == len(raw), 'map end')
    return support


# Support lists

def is_algorithm(value):
    return is_integer(value) and -2 ** 31 <= value < 2 ** 31


def algorithm(value):
    need(is_algorithm(value), 'algorithm')
    return value


def supported_pairs(value):
    """The support list of the pinned v6 text: parents, [children], [supported, ranges]."""
    need(isinstance(value, list) and value, 'support list')
    need(len(value) <= 64, 'support list length')

    def algorithms(part):
        need(not isinstance(part, list) or len(part) <= 64, 'support list length')
        need(isinstance(part, list) and part and all(map(is_algorithm, part)), 'algorithm list')
        return part
    rest = value[:]
    parents = algorithms(rest.pop(0))
    children = algorithms(rest.pop(0)) if rest and isinstance(rest[0], list) else parents
    every = [(parent, child) for parent in parents for child in children]
    if not rest:
        return every
    need(type(rest[0]) is bool, 'matrix flag')
    supported, listed = rest.pop(0), set()
    need(rest, 'matrix range')  # As the reference: at least one range after the Boolean.

    def index_range(size):
        need(rest and is_integer(rest[0]) and 0 <= rest[0] < size, 'matrix index')
        first, count = int(rest.pop(0)), 1
        if rest and is_integer(rest[0]) and rest[0] < 0:
            count = 1 - int(rest.pop(0))
        need(first + count <= size, 'matrix range')
        return range(first, first + count)
    while rest:
        rows, columns = index_range(len(parents)), index_range(len(children))
        listed |= {(parents[row], children[column]) for row in rows for column in columns}
    return [pair for pair in every if (pair in listed) == supported]
