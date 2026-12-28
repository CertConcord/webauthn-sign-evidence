"""Compares the second reader with the vectors: python3 tools/second-reader/compare.py

The section "Use of the vectors by another implementation" in draft.md gives every input that
a vector does not hold itself, and this file takes them as that section gives them. A case that
has another result, or is refused for another reason, is a difference and ends with exit code 1.

The second part leaves out one statement of the draft at a time and reads the vectors without
it. The number of cases that then differ is fixed in LITERAL.
"""
import base64
import hashlib
import itertools
import json
import re
import sys
from collections import Counter
from pathlib import Path

sys.dont_write_bytecode = True  # A run leaves no files in the checkout.
import ed25519 as curve
import reader
import records
import responses
import tokens
from reader import Refused, leaf_hash, need, node_hash, split_bundle

VECTORS = Path(__file__).resolve().parents[2] / 'vectors'
decode = base64.b64decode


def load(name):
    return json.loads((VECTORS / name).read_text('utf-8'))


form = load('input-form-rejections.json')
limits = load('accepted-input-limits.json')
stored = load('log-proof.json')
ed25519 = load('log-test-policy.json')
ml_dsa = load('log-ml-dsa-87-checkpoint.json')
rejections = load('log-ml-dsa-87-checkpoint-rejections.json')
append = load('same-log-append-renewal.json')
fork = load('same-log-split-view.json')
transition = load('log-signature-transition.json')
equal = load('log-equal-size-checkpoint.json')
larger = load('log-larger-tree.json')
older = load('log-older-proof.json')
small_trees = load('log-older-proof-small-trees.json')
cbor_heads = load('source-v6-cbor-head-forms.json')
artifact_forms = load('log-proof-artifact-forms.json')
record_boundaries = load('record-form-boundaries.json')
key_change = load('log-key-change.json')
token_fields = load('timestamp-token-fields.json')
not_read = load('timestamp-token-not-read.json')
support_length = load('support-list-length.json')
token_form = load('timestamp-token-form.json')
accuracy = load('timestamp-accuracy.json')
coverage = load('timestamp-coverage.json')
renewal = load('first-token-renewal.json')
log_coverage = load('log-checkpoint-coverage.json')
log_time = load('log-time-coverage.json')
record_older = load('log-record-older.json')
validity = load('timestamp-certificate-validity.json')
record_form = load('covered-record-form.json')
token_chain = load('timestamp-token-chain.json')
chain_of_three = load('timestamp-token-chain-of-three.json')
caller_pairs = load('caller-rule-pairs.json')
key_end_pairs = load('log-key-end-rule-pairs.json')
key_end = load('log-time-after-key-end.json')
timed = load('classical-evidence-at-a-validation-time.json')
revoked = load('timestamp-certificate-revoked.json')
rsa = load('rsa-timestamp-response.json')
signer_certificate = load('timestamp-signer-certificate.json')
purpose = load('timestamp-certificate-purpose.json')
certificate_form = load('timestamp-certificate-form.json')
rsa_root_form = load('rsa-timestamp-root-form.json')
rsa_exponent = load('rsa-timestamp-key-exponent.json')
critical = load('timestamp-certificate-critical-extension.json')
signed_attributes = load('timestamp-signed-attributes.json')
boundaries = load('record-reader-boundaries.json')
key_usage = load('timestamp-certificate-key-usage.json')
token_versions = load('timestamp-token-versions.json')
usage_encoding = load('timestamp-key-usage-encoding.json')
token_values = load('timestamp-token-values.json')
rsa_validity = load('rsa-timestamp-certificate-validity.json')
no_revocation = load('timestamp-certificate-no-revocation-extension.json')
rule_order = load('caller-rule-order.json')
jws_time = load('jws-signature-at-a-validation-time.json')
jws_verified = load('jws-verification.json')
beside_rsa = load('jws-signature-beside-the-rsa-token.json')
size_digits = load('log-checkpoint-size-digits.json')
record_content = load('operation-record-content.json')
equation = load('ed25519-signature-equation.json')
identity_key = load('ed25519-identity-key.json')
key_boundary = load('ed25519-public-key-boundary.json')
key_accepted = load('ed25519-public-key-accepted.json')
admission = load('ed25519-key-admission.json')
superseded = json.loads((VECTORS.parent / 'superseded.json').read_text('utf-8'))['entries']


def present(vector, file, group):
    """The cases with the present result, where the vector states that of an earlier rule."""
    other = {item['id']: item for item in superseded
             if (item['file'], item['array']) == (f'vectors/{file}', f'/{group}')}
    listed = {item['id']: {member: item[member] for member in other[item['id']]['earlier'] if member in item}
              for item in vector[group] if item['id'] in other}
    if listed != {name: item['earlier'] for name, item in other.items()}:
        raise SystemExit(f'{file}: a superseded result is not in the vector')
    changed = []
    for item in vector[group]:
        entry = other.get(item['id'], {'earlier': {}, 'now': {}})
        kept = {member: value for member, value in item.items() if member not in entry['earlier']}
        if set(kept) & set(entry['now']):
            raise SystemExit(f'{file}: a member that is new in the index is in the vector')
        changed.append({**kept, **entry['now']})
    return changed


for _group in ('forms', 'cases', 'rsa'):
    purpose[_group] = present(purpose, 'timestamp-certificate-purpose.json', _group)
for _group in ('roots', 'cases'):
    certificate_form[_group] = present(certificate_form, 'timestamp-certificate-form.json', _group)
for _group in ('cases', 'rsa'):
    signed_attributes[_group] = present(signed_attributes, 'timestamp-signed-attributes.json', _group)
key_usage['forms'] = present(key_usage, 'timestamp-certificate-key-usage.json', 'forms')
rsa_root_form['roots'] = present(rsa_root_form, 'rsa-timestamp-root-form.json', 'roots')
operation = (VECTORS / 'operation-evidence.json').read_bytes()
jws = load('optional-jws.json')['compactAscii'].encode('ascii')

KEY = ('origin', 'keyName', 'keyIdHex', 'publicKeyRawHex')
CASES = 3434
left_out = None  # The statement of the draft that the second part leaves out.


# Default inputs of the two form and limit vectors

def log_defaults(item, at):
    default = 'ed25519-external' if left_out == 'default log' else 'ml-dsa-87'
    scheme = item.get('log', default)
    source = ml_dsa if scheme == 'ml-dsa-87' else ed25519
    policy = {**{name: source[name] for name in KEY}, 'signatureScheme': scheme, 'at': at}
    current = ml_dsa['currentCheckpointBase64'] if scheme == 'ml-dsa-87' else \
        stored['proof']['checkpointNoteBase64']
    return policy, decode(source['previousCheckpointBase64']), decode(current)


def proof_input(members, note):
    return {'entryIndex': members['entryIndex'], 'checkpointNote': note,
            'entryBundle': decode(members['entryBundleBase64']),
            'levelZeroTile': decode(members['levelZeroTileBase64']),
            'inclusionPathHex': members['inclusionPathHex'],
            'consistencyPathHex': members['consistencyPathHex']}


def is_whole(value):
    return value is None or isinstance(value, str)


def expand(note):
    if left_out != 'placeholders':
        whole = decode(stored['proof']['checkpointNoteBase64']).decode('utf-8')
        note = re.sub(r'\{([^{}]+)\}', lambda match: whole if match[1] == 'note:ed25519' else
                      form['signatureLines'][match[1]], note)
    return note.encode('utf-8')


def form_checkpoint(item):
    policy, previous, _ = log_defaults(item, ml_dsa['at'])
    if 'previousNote' in item:
        previous = expand(item['previousNote'])
    return reader.log_proof(jws, proof_input(stored['proof'], expand(item['note'])),
                            {**policy, **item.get('policy', {})}, previous)


def form_log_input(item):
    policy, previous, current = log_defaults(item, ml_dsa['at'])
    change, proof = item.get('policy', {}), item.get('proof', {})
    policy = change if is_whole(change) else {**policy, **change}
    if not is_whole(proof):
        proof = proof_input({**stored['proof'], **proof}, current)
    if item.get('call') == 'older':
        return reader.older_log_proof(jws, proof, stored['proof']['consistencyPathHex'], policy,
                                      current)
    return reader.log_proof(jws, proof, policy, previous)


def limit_checkpoint(item):
    policy, previous, _ = log_defaults(item, limits['verificationTime'])
    note = item['note'].encode('utf-8')
    if 'fillNoteToBytes' in item and left_out != 'fill rules':
        start, end = '\u2014 '.encode('utf-8'), b' AAAAAA==\n'
        name = b'a' * (item['fillNoteToBytes'] - len(note) - len(start) - len(end))
        note += start + name + end
    if 'previousNote' in item:
        previous = item['previousNote'].encode('utf-8')
    result = reader.log_proof(jws, proof_input({**stored['proof'], **item.get('proof', {})}, note),
                              {**policy, **item.get('policy', {})}, previous)
    return {'previousSize': result['from'][0], 'currentSize': result['to'][0],
            'index': result['index']}


def artifact(item):
    names = reader.ARTIFACT_NAMES
    if left_out == 'field names':
        names = sorted(names)
    if 'text' in item:
        return reader.proof_artifact(item['text'].encode('utf-8'), names)
    value = {**json.loads(decode(stored['proofArtifactBase64'])), **item['change']}

    def render():
        return json.dumps(value, separators=(',', ':'), ensure_ascii=False).encode('utf-8')
    if 'fillArtifactToBytes' in item and left_out != 'fill rules':
        value['entryBundleBase64'] = ''
        missing = item['fillArtifactToBytes'] - len(render())
        value['entryIndex'] = 2 * 10 ** (missing % 4)
        value['entryBundleBase64'] = 'A' * (missing - missing % 4)
    return reader.proof_artifact(render(), names)


def outer(item):
    names = reader.OUTER_NAMES
    if left_out == 'field names':
        names = [name.replace('unverifiedLog', 'log') for name in names]
    return reader.outer_record(item['text'].encode('utf-8'), names)


def cbor(item):
    raw = bytes.fromhex(item['hex'])
    if left_out != 'fill rules':
        raw += b'\1' * item.get('thenBytes01', 0)
    if item['call'] == 'response':
        return reader.sign_response(raw)
    return reader.sign_request(raw, item['call'] == 'framing').hex()


# Inputs of the other log vectors

def restored(text):
    return reader.proof_artifact(decode(text))


five = restored(stored['proofArtifactBase64'])
seven = restored(append['appendedProofArtifactBase64'])
seven_entries = split_bundle(seven['entryBundle'])
transition_policies = {
    'ml-dsa-87': transition['mlDsa87Policy'],
    'ed25519-external': {name: ed25519[name] for name in KEY},
}


def rejection_note(name):
    prefix, _, member = name.partition(':')
    return decode(ml_dsa[member] if member else rejections['notes'][prefix]['noteBase64'])


def rejection_case(item):
    policy = {**{name: ml_dsa[name] for name in KEY}, 'signatureScheme': 'ml-dsa-87',
              'at': ml_dsa['at']}
    names = item.get('policy', {})
    if 'publicKeyRawHex' in names:
        policy['publicKeyRawHex'] = rejections[names['publicKeyRawHex']]
    if 'keyIdHex' in names:
        policy['keyIdHex'] = rejections['keyIdsHex'][names['keyIdHex']]
    return reader.log_proof(jws, {**five, 'checkpointNote': rejection_note(item['current'])},
                            policy, rejection_note(item['previous']))


def note_of(name, own):
    prefix, _, member = name.partition(':')
    return decode({'transition': transition, 'larger': larger}[prefix]['notes'][member]
                  if member else own['notes'][prefix])


def tree_size(note):
    return int(note.split(b'\n')[1])


def equal_case(item):
    note = note_of(item['proof'], equal)
    path = {'empty': [], 'three-to-five': five['consistencyPathHex'],
            'five-to-seven': seven['consistencyPathHex']}[item['consistencyPath']]
    proof = {**(seven if tree_size(note) == 7 else five), 'checkpointNote': note,
             'consistencyPathHex': path}
    return reader.log_proof(jws, proof, transition_policies[item['scheme']],
                            note_of(item['accepted'], equal))


def changed(value):
    return ('1' if value[0] == '0' else '0') + value[1:]


def transition_step(item):
    name, case = item['step'], item['case']
    notes = [decode(transition['notes'][case[size]]) for size in ('five', 'seven')]
    if name == 'ed25519From3To5':
        return reader.log_proof(jws, {**five, 'checkpointNote': notes[0]},
                                transition_policies['ed25519-external'],
                                decode(ed25519['previousCheckpointBase64']))
    path = list(seven['consistencyPathHex'])
    if case.get('changedConsistencyPath'):
        path[0] = changed(path[0])
    scheme = 'ml-dsa-87' if name.startswith('mlDsa87') else 'ed25519-external'
    return reader.log_proof(jws, {**seven, 'checkpointNote': notes[1], 'consistencyPathHex': path},
                            transition_policies[scheme], notes[0])


def larger_entry(index):
    if index < 7:
        return seven_entries[index]
    if index in larger['entries']['jwsIndexes']:
        return reader.log_entry(jws)
    return (larger['entries']['label'] + str(index)).encode('utf-8')


def tile_proof(entries, **members):
    return {**members, 'levelZeroTile': b''.join(map(leaf_hash, entries)),
            'entryBundle': b''.join(len(x).to_bytes(2, 'big') + x for x in entries)}


def larger_proof(item, note):
    first = item['index'] - item['index'] % 256
    entries = [larger_entry(at) for at in range(first, min(first + 256, item['size']))]
    return tile_proof(entries, entryIndex=item['index'], checkpointNote=note,
                      inclusionPathHex=list(item['inclusionPathHex']),
                      consistencyPathHex=list(item['consistencyPathHex']))


larger_accepted = {item['id']: item for item in larger['accepted']}


def larger_case(item):
    return reader.log_proof(jws, larger_proof(item, note_of(item['current'], larger)),
                            transition_policies['ml-dsa-87'], note_of(item['previous'], larger))


def larger_change(item):
    name, base = item['id'], larger_accepted.get(item['base'])
    if base:
        proof = larger_proof(base, note_of(base['current'], larger))
        previous = note_of(base['previous'], larger)
    else:
        previous = note_of('transition:fiveBoth', larger)
        proof = {**five, 'checkpointNote': previous, 'consistencyPathHex': [],
                 'inclusionPathHex': list(five['inclusionPathHex'])}
    reader.log_proof(jws, proof, transition_policies['ml-dsa-87'], previous)
    if 'another-entry-replaced' in name:
        entries = split_bundle(proof['entryBundle'])
        entries[4] = b'another entry'
        proof.update(tile_proof(entries))
    if name.endswith('short-path'):
        proof['inclusionPathHex'].pop()
    if name == 'another-tile':
        proof.update(tile_proof([larger_entry(at) for at in range(256)]))
    elif name == 'full-tile-one-hash-short':
        proof['levelZeroTile'] = proof['levelZeroTile'][:-32]
    elif name == 'full-tile-for-partial-tile':
        proof['levelZeroTile'] = tile_proof(
            [larger_entry(at) for at in range(256, 512)])['levelZeroTile']
    elif name == 'last-path-node-changed':
        proof['inclusionPathHex'][-1] = changed(proof['inclusionPathHex'][-1])
    elif name == 'first-path-node-changed':
        proof['inclusionPathHex'][0] = changed(proof['inclusionPathHex'][0])
    elif name == 'consistency-node-changed':
        proof['consistencyPathHex'][-1] = changed(proof['consistencyPathHex'][-1])
    elif name == 'size-above-safe-integers':
        proof['checkpointNote'] = note_of('sizeUnsafe', larger)
    elif 'another-entry-replaced' not in name:
        raise KeyError(name)
    return reader.log_proof(jws, proof, transition_policies['ml-dsa-87'], previous)


stored_proofs = {'five': five, 'seven': seven, 'fork': restored(fork['forkProofArtifactBase64'])}


def older_note(name):
    prefix, _, member = name.partition(':')
    if prefix == 'policy':
        return decode(ed25519['previousCheckpointBase64'])
    if prefix == 'artifact':
        return stored_proofs[member]['checkpointNote']
    return note_of(name, older)


def older_case(item):
    note, change, text = older_note(item['note']), item.get('change'), jws
    prefix, _, member = item['proof'].partition(':')
    if prefix == 'larger':
        proof = larger_proof(larger_accepted[member], note)
    elif prefix == 'three':
        first, second, _ = entries = seven_entries[:3]
        proof = tile_proof(entries, entryIndex=2, checkpointNote=note, consistencyPathHex=[],
                           inclusionPathHex=[node_hash(leaf_hash(first), leaf_hash(second)).hex()])
    else:
        proof = {**stored_proofs[prefix], 'checkpointNote': note}
    path, accepted = list(older['paths'][item['path']]), older_note(item['accepted'])
    if change == 'own-path-damaged':
        proof['consistencyPathHex'] = ['no hash']
    elif change == 'path-node-changed':
        path[-1] = changed(path[-1])
    elif change == 'path-one-node-short':
        path.pop()
    elif change == 'path-one-node-long':
        path.append(path[-1])
    elif change == 'accepted-signature-changed':
        head, _, value = accepted.rstrip(b'\n').rpartition(b' ')
        signature = bytearray(decode(value))
        signature[-1000] ^= 1
        accepted = head + b' ' + base64.b64encode(signature) + b'\n'
    elif change == 'inclusion-node-changed':
        proof['inclusionPathHex'] = [changed(proof['inclusionPathHex'][0]),
                                     *proof['inclusionPathHex'][1:]]
    elif change == 'another-jws':
        text = b'a.different.jws'
    elif change is not None:
        raise KeyError(change)
    return reader.older_log_proof(text, proof, path, transition_policies[item['scheme']], accepted)


def key_change_step(item, name):
    notes = {at: decode(key_change['notes'][item[name][at]]) for at in ('from', 'to')}
    first, last = (tree_size(notes[at]) for at in ('from', 'to'))
    entries = seven_entries[:3]
    three = tile_proof(entries, entryIndex=2, consistencyPathHex=[],
                       inclusionPathHex=[node_hash(*map(leaf_hash, entries[:2])).hex()])
    proofs = {3: three, 5: five, 7: seven}
    path = [] if first == last else proofs[last]['consistencyPathHex']
    policy = key_change[f'{name}Policy']
    if item['call'] == 'older':
        return reader.older_log_proof(jws, {**proofs[first], 'checkpointNote': notes['from']},
                                      path, policy, notes['to'])
    return reader.log_proof(jws, {**proofs[last], 'checkpointNote': notes['to'],
                                  'consistencyPathHex': path}, policy, notes['from'])


def key_change_case(item):
    if item['part'] != 'change':
        return key_change_step(item['case'], item['part'])
    return reader.key_change(key_change_step(item['case'], 'oldKey'),
                             key_change_step(item['case'], 'newKey'))


# Timestamp tokens

RENEWAL_RECORD = decode(renewal['covered']['snapshotAndRoot']['bytesBase64'])
OTHER_OPERATION = operation.replace(
    json.loads(operation)['signingOperation']['signatureHex'].encode('ascii'),
    load('optional-jws.json')['signatureHex'].encode('ascii'))


def certificate_of(pem):
    return decode(re.sub('-----[A-Z ]+-----|\\s', '', pem))


SNAPSHOT = decode(load('later-timestamp.json')['frozenOuterSnapshotBase64'])
RSA_ROOT = certificate_of(load('optional-jws-response.json')['testRootPem'])
JWS_KEY = bytes.fromhex(load('optional-jws.json')['publicKeySpkiDerHex'])
CHECKPOINTS = {'previous': decode(ed25519['previousCheckpointBase64']),
               'current': decode(stored['proof']['checkpointNoteBase64'])}


def covered_bytes(vector, name):
    named = {'operation': operation, 'renewalRecord': RENEWAL_RECORD}
    return named[name] if name in named else decode(vector['covered'][name]['bytesBase64'])


def token_case(vector, item, anchor=None, covered=None, **expected):
    """One case: a token with its covered bytes, its root and the expected members."""
    token = item['token']
    if covered is None:
        covered = covered_bytes(vector, token['covered'])
    anchor = anchor or vector.get('tokenTrustAnchorDerBase64') or vector['trustAnchorDerBase64']
    case = {'result': 'accepted', **item, 'covered': covered, 'anchor': decode(anchor)}
    if 'error' in item:
        case.update(result='refused', rule=item['error'])
    if case['result'] == 'refused':
        return case
    stated = {'genTime': token['genTime'], **item.get('expected', {}), **expected}
    if 'accuracySeconds' in token:
        stated['accuracyMicros'] = token['accuracySeconds'] * 1000000
    return {**case, 'expected': stated}


def read_token(item):
    result = tokens.token(tokens.from_base64(item['token']['tokenDerBase64']), item['covered'],
                          item['anchor'])
    latest = tokens.latest_time(result, item.get('policyAccuracyMicros'))
    if 'deadline' in item:
        before = (latest is not None and latest < tokens.micros(item['deadline']) and
                  tokens.within_validity(result, item.get('policyAccuracyMicros')))
        result['deadline'] = 'before' if before else 'not-before'
    result['latestTime'] = latest
    return {name: result[name] for name in item['expected']} if 'expected' in item else result


def validity_case(item):
    """The deadline, if the case has one, and then the validity periods."""
    covered = item['token']['covered']
    source = {'bothCheckpoints': log_coverage}.get(covered, renewal)
    result = tokens.token(
        tokens.from_base64(item['token']['tokenDerBase64']),
        operation if covered == 'operation' else covered_bytes(source, covered),
        decode(validity['certificates'][item['certificates']]['rootDerBase64']))
    need(result['genTime'] == item['token']['genTime'], 'stated genTime')
    accuracy_of_policy = item.get('policyAccuracyMicros')
    if 'deadline' in item:
        latest = tokens.latest_time(result, accuracy_of_policy)
        need(latest is not None and latest < tokens.micros(item['deadline']), 'deadline')
    need(tokens.within_validity(result, accuracy_of_policy), 'certificate validity')


def token_chain_case(item, vector=token_chain, deadline='classicalDeadline', facts=()):
    # The first token covers the operation, whatever record its link names.
    links = [(decode(vector['tokens'][link['token']]['tokenDerBase64']),
              decode(vector['recordsBase64'][link['record']])
              if place > 0 and link['record'] != 'operation' else operation)
             for place, link in enumerate(item['chain'])]
    chain_of_tokens(links, vector, item, vector[deadline], item['validationTime'], facts)
    return 'counts'


def revocation_facts(item, validation_time, vector=revoked):
    """The section on revoked certificates: the facts of a case that apply at this time."""
    if 'revocations' not in item:
        return []
    facts = item['revocations']
    need(isinstance(facts, list), 'form of the revocations')
    result = []
    for fact in facts:
        need(isinstance(fact, dict) and {'certificate', 'revokedAt'} <= set(fact) <=
             {'certificate', 'revokedAt', 'reason', 'invalidityDate'}, 'form of the revocations')
        reason = fact.get('reason')
        need('reason' not in fact or type(reason) is int and
             (0 <= reason <= 6 or 9 <= reason <= 10), 'form of the revocations')
        try:
            raw = decode(vector['certificatesDerBase64'][fact['certificate']])
            stated = tokens.certificate(raw)
            times = [fact[name] for name in ('revokedAt', 'invalidityDate') if name in fact]
            need(all(re.fullmatch('[0-9]{4}-[0-9]{2}-[0-9]{2}T([0-9]{2}:){2}[0-9]{2}Z', time)
                     for time in times), 'time')
            limit = min(map(tokens.micros, times))
        except (Refused, ValueError, TypeError, IndexError):
            raise Refused('form of the revocations') from None
        if limit <= tokens.micros(validation_time):
            result.append({'certificate': raw, 'key': (stated['algorithm'], stated['key']),
                           'limit': limit, 'plain': reason in (0, 3, 4, 5)})
    return result


def revoked_limits(facts, certificate, key, latest):
    """Refuses a token from after the revocation, and returns the limits for its renewal."""
    need(all(latest < fact['limit'] for fact in facts
             if fact['plain'] and fact['certificate'] == certificate), 'token after the revocation')
    return [fact['limit'] for fact in facts if not fact['plain'] and fact['key'] == key]


def revoked_chain_case(item, vector=revoked):
    evidence = item['evidence']
    facts = revocation_facts(item, item['validationTime'], vector)
    timed_chain(evidence, operation, vector['operationDeadline'], item['validationTime'], vector, facts)
    return 'counts'


def with_changes(raw, changes):
    """The bytes with each change; the offsets are those of the original bytes."""
    for change in reversed(changes):
        start, end = change['at'], change['at'] + change['remove']
        raw = raw[:start] + bytes.fromhex(change['insertHex']) + raw[end:]
    return raw


def with_whole_tokens(vector):
    """The vector with the bytes of the tokens that it holds as changes of another one."""
    whole = {}
    for name, item in vector['tokens'].items():
        if 'of' in item:
            raw = with_changes(decode(whole[item['of']]['tokenDerBase64']), item['changes'])
            item = {**item, 'tokenDerBase64': base64.b64encode(raw).decode()}
        whole[name] = item
    return {**vector, 'tokens': whole}


signer_certificate = with_whole_tokens(signer_certificate)


def not_read_case(item):
    """A chain, and the limit of this reader at which it stops, if it stops at one."""
    limit = None
    try:
        facts = revocation_facts(item, item['validationTime'], not_read)
        return token_chain_case(item, not_read, 'operationDeadline', facts)
    except Refused as error:
        limit = getattr(error, 'limit', None)
        raise
    finally:
        need(limit == item.get('limit'), f'limit {limit}')
        need(item['unread'] is (limit is not None), 'unread')


def algorithm_case(item):
    """The readable token with two other algorithms of the signer."""
    change = not_read['algorithmChanges']
    raw = bytearray(decode(not_read['tokens'][change['token']]['tokenDerBase64']))
    for member in ('digestAlgorithm', 'signatureAlgorithm'):
        new, at = bytes.fromhex(item[member + 'Hex']), change[member + 'At']
        raw[at:at + len(new)] = new
    source = {**not_read, 'tokens': {'changed': {'tokenDerBase64': base64.b64encode(raw).decode()}}}
    limit = None
    try:
        return token_chain_case({'chain': [{'token': 'changed'}], 'root': 'first', 'trusted': ['first'],
                                 'validationTime': '2026-12-15T00:00:00Z'}, source, 'operationDeadline')
    except Refused as error:
        limit = getattr(error, 'limit', None)
        raise
    finally:
        need(limit == item.get('limit'), f'limit {limit}')
        need(item['unread'] is (limit is not None), 'unread')


def field_token_case(item):
    """A token of the other vector as a chain of one, with its limit."""
    source = {**token_fields, 'tokens': {item['id']: item['token']}, 'recordsBase64': {}, 'operationDeadline':
              not_read['operationDeadline'], 'rootsDerBase64': {'root': token_fields['trustAnchorDerBase64']}}
    limit = None
    try:
        return token_chain_case({'chain': [{'token': item['id']}], 'root': 'root', 'trusted': ['root'],
                                 'validationTime': '2026-12-15T00:00:00Z'}, source, 'operationDeadline')
    except Refused as error:
        limit = getattr(error, 'limit', None)
        raise
    finally:
        need(limit == not_read['fieldTokens']['limits'].get(item['id']), f'limit {limit}')


def signer_certificate_case(item, vector=signer_certificate):
    stated = vector['tokens'][item['token']]
    result = tokens.token(decode(stated['tokenDerBase64']), operation,
                          decode(vector['rootsDerBase64']['root']))
    need(result['genTime'] == stated['genTime'], 'stated genTime')
    return 'read'


def chain_of_tokens(links, vector, item, deadline, validation_time, facts=()):
    """The section on a token whose certificates have ended, and the first latest time."""
    need(links, 'empty chain')
    try:
        held = [records.token_renewal_record(covered) for _, covered in links[1:]]
    except Refused:
        raise Refused('renewal record') from None
    need([token for token, _ in held] == [token for token, _ in links[:-1]], 'renewed token')
    roots = {name: decode(value) for name, value in vector['rootsDerBase64'].items()}
    named = [root for _, root in held] + [roots[item['root']]]
    need(set(named) <= {roots[name] for name in item['trusted']}, 'trust anchor')
    before = first = None
    results = []
    for (raw, covered), root in zip(links, named):
        try:
            result = tokens.token(raw, covered, root)
        except Refused as error:
            raise tokens.again(error, 'token of the chain') from None
        need(tokens.within_validity(result), 'certificate validity')
        latest = tokens.latest_time(result)
        if before is None:
            need(latest < (deadline if isinstance(deadline, int) else tokens.micros(deadline)), 'deadline')
            first = latest
        else:
            need(latest < min(end for _, end in before['validity']), 'late renewal')
            need(latest >= before['genTimeMicros'], 'order of the tokens')
        before = result
        results.append(result)
    now = tokens.micros(validation_time)
    need(now >= before['genTimeMicros'], 'validation before the token')
    need(now <= min(end for _, end in before['validity']), 'end of the certificates')
    for result, following in zip(results, [*results[1:], None]):
        for limit in revoked_limits(facts, result['certificate'], result['key'], tokens.latest_time(result)):
            need(following is not None and tokens.latest_time(following) < limit, 'renewal before the revocation')
    return first


def timed_chain(evidence, covered, deadline, validation_time, vector=timed, facts=()):
    """The chain of a case whose first token covers these bytes."""
    need(evidence['chain'], 'empty chain')
    first, *later = evidence['chain']
    links = [(decode(vector['tokens'][first['token']]['tokenDerBase64']), covered),
             *((decode(vector['tokens'][link['token']]['tokenDerBase64']),
                decode(vector['recordsBase64'][link['record']])) for link in later)]
    return chain_of_tokens(links, vector, evidence, deadline, validation_time, facts)


def first_token(root=RSA_ROOT, snapshot=SNAPSHOT):
    """The RSA token in the outer snapshot, read with the request beside it."""
    covered, request, response, _ = reader.outer_record(snapshot)
    first = responses.response(response, request, covered, root)
    return {**first, 'ends': [end for _, end in first['validity']]}


def rsa_root(item):
    """The RSA root that the caller of the case has configured."""
    name = item.get('rsaRoot', 'stored')
    return RSA_ROOT if name == 'stored' else decode(rsa_validity['rsaRootsDerBase64'][name])


def has_certificates(vector):
    """Whether a vector holds the certificates of its facts and records of its own for the RSA token."""
    return 'recordName' in vector or any(
        vector is own for own in (rsa_validity, rule_order, jws_time, jws_verified, beside_rsa))


def renewal_bytes(name, vector):
    """The bytes that the first renewal covers. Four vectors hold records of their own."""
    if has_certificates(vector) and name in vector['recordsBase64']:
        return decode(vector['recordsBase64'][name])
    return covered_bytes(renewal, name)


def stated_times():
    """Whether the vectors state the times that this reader finds in the RSA token."""
    first, period = first_token(), timed['firstTokenPeriod']
    found = [first['genTimeMicros'], *first['ends'], first['latest']]
    return found == [*map(tokens.micros, (period['genTime'], period['signerNotAfter'],
                                          period['rootNotAfter'], revoked['firstTokenLatest']))]


def renewal_contents(raw, snapshot=SNAPSHOT):
    """The snapshot, the RSA root and perhaps the JWS key in covered bytes, or nothing."""
    if raw == snapshot:
        return [raw, None]
    try:
        return records.renewal_record(raw)
    except Refused:
        return [None, None]


def first_token_case(item, vector=timed, first=None, snapshot=SNAPSHOT):
    """The RSA token at a validation time. A test can give another result of its reader."""
    root = rsa_root(item)
    first, now = first or first_token(root, snapshot), tokens.micros(item['validationTime'])
    deadline = tokens.micros(item.get('deadline', timed['timestampDeadline']))
    facts = revocation_facts(item, item['validationTime'],
                             vector if has_certificates(vector) else revoked)
    need(now >= first['genTimeMicros'], 'validation before the RSA token')
    need(tokens.within_validity(first), 'validity of the RSA certificates')
    limits = revoked_limits(facts, first['certificate'], first['key'], first['latest'])
    if 'evidence' not in item:
        need(not limits and now < deadline and all(now <= end for end in first['ends']),
             'RSA token without a renewal')
        return 'counts'
    covered = renewal_bytes(item['evidence']['record'], vector)
    held = renewal_contents(covered, snapshot)
    need(held[0] == snapshot, 'snapshot in the record')
    need(held[1] == root, 'RSA root in the record')
    latest = timed_chain(item['evidence'], covered, min(deadline, *first['ends'], *limits),
                         item['validationTime'], vector, facts)
    need(latest >= first['genTimeMicros'], 'renewal before the RSA token')
    return 'counts'


def renewed_first_token(root, renewed, first=None):
    """The older caller without a validation time, which always requires a renewal: the covered
    bytes and the token of it, or None. A renewal with an RSA token has None as its token."""
    first = first or first_token(root)
    if not tokens.within_validity(first):
        return 'first-token-outside-its-certificates'
    if renewed is None:
        return 'no-renewal'
    raw, token = renewed
    if token is None:
        return 'renewal-not-post-quantum'
    snapshot, held, *_ = renewal_contents(raw)
    if tokens.latest_time(token) >= min(tokens.micros(renewal['timestampDeadline']), *first['ends']):
        return 'renewal-too-late'
    if not tokens.within_validity(token):
        return 'renewal-outside-its-certificates'
    if snapshot != SNAPSHOT:
        return 'snapshot-not-covered'
    return 'counts' if held == root else 'root-not-covered'


def second_rsa_token(name):
    """The stored RSA token over the snapshot, as a renewal that is not post-quantum."""
    source = load(name)
    responses.response(decode(source['laterResponseDerBase64']),
                       decode(source['laterRequestDerBase64']), SNAPSHOT, RSA_ROOT)
    return SNAPSHOT, None


def rsa_validity_case(item):
    stated = item['renewal']
    if stated is None:
        return renewed_first_token(rsa_root(item), None)
    if isinstance(stated, str):
        return renewed_first_token(rsa_root(item), second_rsa_token(stated))
    return renewed_first_token(rsa_root(item), renewal_of(stated, rsa_validity))


def renewal_of(stated, vector):
    """The record and the token of a renewal whose vector has them under the root named root."""
    raw = renewal_bytes(stated['record'], vector)
    return raw, tokens.token(decode(vector['tokens'][stated['token']]['tokenDerBase64']), raw,
                             decode(vector['rootsDerBase64']['root']))


def rsa_period_case(item):
    """Whether both callers find the token inside periods that the stored certificates do not have."""
    first = {**first_token(), 'validity': [
        [tokens.micros(time) for time in item[name]] for name in ('signerPeriod', 'rootPeriod')]}
    without_time = renewed_first_token(RSA_ROOT, None, first)
    try:
        first_token_case({'validationTime': '2026-12-01T00:00:00Z'}, rsa_validity, first)
    except Refused as refusal:
        need(str(refusal) == 'validity of the RSA certificates' and
             without_time == 'first-token-outside-its-certificates', 'the two callers differ')
        return False
    need(without_time == 'no-renewal', 'the two callers differ')
    return True


def rsa_root_periods():
    """Whether this reader finds the periods that the validity vector states."""
    return all(first_token(rsa_root({'rsaRoot': name}))['validity'] == [
        [tokens.micros(time) for time in period]
        for period in (rsa_validity['certificatePeriods']['rsa'], stated)]
        for name, stated in rsa_validity['rootPeriods'].items())


def no_revocation_case(item):
    """A token of the vector over the operation, or the stored RSA response under a root of it."""
    if 'token' in item:
        return critical_case(item, no_revocation)
    stored = next(case for case in rsa['cases'] if case['id'] == 'stored-response')
    responses.response(decode(stored['responseDerBase64']), decode(stored['requestDerBase64']),
                       decode(rsa['coveredBase64'][stored['covered']]),
                       decode(no_revocation['rootsDerBase64'][item['rsaRoot']]))
    return 'read'


def renewal_case(item):
    """The older caller, and the decision on the JWS signature by the same renewal."""
    name, without = item['renewal'], {'jwsSignature': 'does-not-count'}
    if name is None:
        return {'firstToken': renewed_first_token(RSA_ROOT, None), **without}
    if name == 'later-timestamp.json':
        return {'firstToken': renewed_first_token(RSA_ROOT, second_rsa_token(name)), **without}
    stated = renewal['tokens'][name]
    raw = covered_bytes(renewal, stated['covered'])
    token = tokens.token(decode(stated['tokenDerBase64']), raw, decode(renewal['trustAnchorDerBase64']))
    return {'firstToken': renewed_first_token(RSA_ROOT, (raw, token)), 'jwsSignature': jws_signature(raw, token)}


def jws_signature(raw, token):
    """Whether the Ed25519 signature of the JWS counts through the same renewal."""
    snapshot, _, *key = renewal_contents(raw)
    counts = (tokens.latest_time(token) < tokens.micros(renewal['jwsDeadline']) and
              tokens.within_validity(token) and snapshot == SNAPSHOT and
              key == [JWS_KEY])
    return 'counts' if counts else 'does-not-count'


def checkpoint_coverage_case(item):
    return checkpoint_coverage([
        (stated, covered_bytes(log_coverage, stated['covered']), log_coverage['trustAnchorDerBase64'])
        for stated in (log_coverage['tokens'][name] for name in item['tokens'])])


def checkpoint_coverage(given):
    """Whether one of the tokens covers each Ed25519 checkpoint signature in time."""
    counts = dict.fromkeys(CHECKPOINTS, False)
    for stated, raw, root in given:
        token = tokens.token(decode(stated['tokenDerBase64']), raw, decode(root))
        try:
            key, *held = records.checkpoint_record(raw)
        except Refused:
            continue
        if (tokens.latest_time(token) < tokens.micros(log_coverage['classicalDeadline']) and
                tokens.within_validity(token) and key == ed25519['publicKeyRawHex']):
            for signature, note in CHECKPOINTS.items():
                counts[signature] |= note in held
    return counts


def response_form(form):
    """A case of the RSA response vector with other bytes at some offsets."""
    item = dict(next(case for case in rsa['cases'] if case['id'] == form['of']))
    raw = with_changes(decode(item[form['in'] + 'DerBase64']), form['changes'])
    return {**item, 'id': form['id'], 'expected': form['expected'],
            form['in'] + 'DerBase64': base64.b64encode(raw).decode()}


def response_case(item):
    responses.response(decode(item['responseDerBase64']), decode(item['requestDerBase64']),
                       decode(rsa['coveredBase64'][item['covered']]),
                       decode(rsa['rootsDerBase64'][item['root']]))
    return 'counts'


FORM_OF_A_ROOT = {'one-certificate', 'signed-fields', 'names-of-the-certificate', 'validity-period',
                  'extensions'}


def rsa_root_form_case(item):
    """The form alone refuses the root exactly if the stated condition is one of the form."""
    root = with_changes(decode(rsa['rootsDerBase64']['root']), item['changes'])
    try:
        signs = tokens.token_certificate(root, 'form', rsa=True)['signsCertificates']
    except Refused:
        signs = None
    # Only the form of the extensions refuses a root that an earlier rule accepted.
    condition = item.get('condition', None if item['expected'] == 'read' else 'extensions')
    if signs != (None if condition in FORM_OF_A_ROOT else
                 condition not in ('ca-certificate', 'certificate-signing')):
        raise SystemExit(f"{item['id']}: another condition")
    return rsa_root_case(item)


def rsa_exponent_form_case(item):
    """Whether the form of the changed certificate alone allows it. No signature is verified."""
    tokens.token_certificate(with_changes(decode(rsa['rootsDerBase64'][item['in']]), item['changes']),
                             'RSA certificate chain', rsa=True)
    return 'read'


def rsa_exponent_response_case(item):
    """A whole response under its own root, with the request of the stored one."""
    stored = next(case for case in rsa['cases'] if case['id'] == 'stored-response')
    responses.response(decode(item['responseDerBase64']), decode(stored['requestDerBase64']),
                       decode(rsa['coveredBase64'][stored['covered']]), decode(item['rootDerBase64']))
    return 'read'


def rsa_root_case(item):
    """The stored RSA response, where the root or the response has the changes of the item."""
    stored = next(case for case in rsa['cases'] if case['id'] == 'stored-response')
    raw, root = decode(stored['responseDerBase64']), decode(rsa['rootsDerBase64']['root'])
    if item['in'] == 'root':
        root = with_changes(root, item['changes'])
    else:
        raw = with_changes(raw, item['changes'])
    responses.response(raw, decode(stored['requestDerBase64']),
                       decode(rsa['coveredBase64'][stored['covered']]), root)
    return 'read'


def rsa_pair_case(item):
    """The key identifiers of two changed certificates, which must both have the stated form."""
    signer, root = (
        tokens.token_certificate(with_changes(decode(rsa['rootsDerBase64'][name]),
                                              item[name + 'Changes']), 'form of a pair', rsa=True)
        for name in ('signer', 'root'))
    need(responses.same_key_identifier(signer, root), 'RSA certificate chain')
    return 'read'


def checkpoint_signature_at(item, evidence, note, vector):
    """One Ed25519 checkpoint signature at a validation time, with the chain that is given for it."""
    need(evidence is not None, 'no coverage')
    stated = evidence['record']
    raw = decode(vector['recordsBase64'][stated]) if stated in vector['recordsBase64'] else \
        covered_bytes(log_coverage, stated)
    try:
        key, *held = records.checkpoint_record(raw)
    except Refused:
        raise Refused('checkpoint record') from None
    need(key == ed25519['publicKeyRawHex'], 'log key in the record')
    need(note in held, 'checkpoint in the record')
    # The form of the facts comes after the record, like for the operation signature.
    facts = revocation_facts(item, item['validationTime'], vector)
    timed_chain(evidence, raw, timed['checkpointDeadline'], item['validationTime'], vector, facts)
    return 'counts'


def checkpoint_time_case(item, vector=timed):
    """Each of the two Ed25519 checkpoint signatures with its own chain."""
    results = {}
    for name, note in CHECKPOINTS.items():
        try:
            results[name] = checkpoint_signature_at(item, item.get(name), note, vector)
        except Refused as refusal:
            results[name] = next(rule for rule in [*timed['rules'], *token_chain['rules'], *revoked['rules']]
                                 if REASONS.get(rule) == str(refusal))
    return results


def base64url(text):
    """The bytes of base64url without padding, which has one text for each byte string."""
    try:
        raw = base64.urlsafe_b64decode(text + '=' * (-len(text) % 4))
    except ValueError:
        raise Refused('JWS form') from None
    need(base64.urlsafe_b64encode(raw).rstrip(b'=') == text.encode('ascii'), 'JWS form')
    return raw


def jws_signing_input(raw):
    """The signing input and the signature of a compact JWS whose header holds only the algorithm EdDSA."""
    parts = raw.decode('latin-1').split('.')
    need(len(parts) == 3, 'JWS form')
    header, _, signature = map(base64url, parts)
    try:
        members = records.covered_record(header)
    except Refused:
        raise Refused('JWS form') from None
    need(members == {'alg': 'EdDSA'} and len(signature) == 64, 'JWS form')
    return '.'.join(parts[:2]).encode('ascii'), signature


def verified_jws(snapshot, spki):
    """The signature of the JWS in the snapshot under the key that the caller holds."""
    content, signature = jws_signing_input(reader.outer_record(snapshot)[0])
    prefix, key = spki[:12], spki[12:]
    need(prefix == JWS_KEY[:12] and len(key) == 32 and curve.key_refusal(key) is None and
         curve.valid(key, content, signature), 'JWS signature')


def jws_signature_at(item, vector=jws_time, snapshot=SNAPSHOT, spki=JWS_KEY):
    """The Ed25519 signature of the JWS at a validation time."""
    verified_jws(snapshot, spki)
    need('evidence' in item, 'no coverage')
    covered = renewal_bytes(item['evidence']['record'], vector)
    held, _, *key = renewal_contents(covered, snapshot)
    need(held == snapshot, 'snapshot in the record')
    need(key == [spki], 'JWS key in the record')
    facts = revocation_facts(item, item['validationTime'], vector)
    timed_chain(item['evidence'], covered, vector['jwsDeadline'], item['validationTime'], vector, facts)
    return 'counts'


def jws_verification_case(item):
    """The same caller with the snapshot and the key of the case."""
    return jws_signature_at(item, jws_verified, decode(jws_verified['snapshotsBase64'][item['snapshot']]),
                            bytes.fromhex(jws_verified['keysSpkiDerHex'][item['key']]))


def jws_time_case(item):
    """The JWS signature and the RSA token with the same evidence."""
    results = {}
    for name, call in (('jwsSignature', jws_signature_at),
                       ('firstToken', lambda item: first_token_case(item, jws_time))):
        try:
            results[name] = call(item)
        except Refused as refusal:
            results[name] = next(rule for rule in [*jws_time['rules'], *timed['rules'], *token_chain['rules'],
                                                   *revoked['rules']] if REASONS.get(rule) == str(refusal))
    return results


def beside_rsa_case(item):
    """The JWS signature and the RSA token in the snapshot of the case. testDeadline is only for the first."""
    snapshot, results = decode(beside_rsa['snapshotsBase64'][item['snapshot']]), {}
    vector = {**beside_rsa, 'jwsDeadline': item.get('testDeadline', beside_rsa['jwsDeadline'])}
    covered = decode(beside_rsa['recordsBase64'][item['evidence']['record']])
    verified_jws(snapshot, JWS_KEY)
    held, _, key = renewal_contents(covered, snapshot)
    need((held, key) == (snapshot, JWS_KEY), 'snapshot in the record')
    timed_chain(item['evidence'], covered, vector['jwsDeadline'], item['validationTime'], beside_rsa)
    results['jwsSignature'] = 'counts'
    try:
        results['firstToken'] = first_token_case(item, beside_rsa, snapshot=snapshot)
    except Refused as refusal:
        rules = [(rule, REASONS.get('rsa ' + rule)) for rule in rsa['rules']]
        rules += [(rule, REASONS.get(rule)) for rule in token_chain['rules']]
        results['firstToken'] = next(rule for rule, reason in rules if reason == str(refusal))
    return results


def remembered(function):
    """The function with its results kept by the bytes of its arguments."""
    kept = {}

    def call(*given):
        if given not in kept:
            try:
                kept[given] = function(*given), None
            except Refused as refusal:
                kept[given] = None, str(refusal)
        value, reason = kept[given]
        if reason is not None:
            raise Refused(reason)
        return value
    return call


def combination_case(item):
    """The JWS signature for one record with every chain, pair of root and anchors, time and list of facts."""
    global verified_jws
    vector = {'jws-verification.json': jws_verified, 'jws-signature-at-a-validation-time.json': jws_time,
              'jws-signature-beside-the-rsa-token.json': beside_rsa}[item['vector']]
    cases = [case for case in vector['cases'] if 'evidence' in case and 'parts' not in vector]
    lists = [[], [], [], []]
    if 'parts' in vector:
        parts = vector['parts']
        lists = [parts['chains'], [(pair['root'], pair['trusted']) for pair in parts['roots']], parts['times'],
                 [facts.get('revocations', 'absent') for facts in parts['facts']]]
    for case in cases:
        evidence = case['evidence']
        for values, value in zip(lists, (evidence['chain'], (evidence['root'], evidence['trusted']),
                                         case['validationTime'], case.get('revocations', 'absent'))):
            if value not in values:
                values.append(value)
    names = {REASONS[rule]: rule for rule in jws_verified['laterRules']}
    snapshot = decode(jws_verified['snapshotsBase64']['original'])
    key = bytes.fromhex(jws_verified['keysSpkiDerHex']['original'])
    plain = tokens.token, verified_jws
    tokens.token, verified_jws = map(remembered, plain)
    found = []
    try:
        for chain, (root, trusted), time, facts in itertools.product(*lists):
            given = {'validationTime': time, 'evidence': {
                'record': item['record'], 'chain': chain, 'root': root, 'trusted': trusted}}
            if facts != 'absent':
                given['revocations'] = facts
            try:
                found.append(jws_signature_at(given, vector, snapshot, key))
            except Refused as refusal:
                found.append(names[str(refusal)])
    finally:
        tokens.token, verified_jws = plain
    return {'count': len(found), 'results': dict(Counter(found)),
            'sha256': hashlib.sha256('\n'.join(found).encode('utf-8')).hexdigest()}


def record_contents():
    """What each kind of record must hold, taken from the vectors with the original values."""
    listed, stated = json.loads(operation), load('optional-jws.json')
    return {
        'operation': [listed['signingOperation']['signatureHex'],
                      listed['keyGeneration']['cosePublicKeyHex'],
                      listed['signingOperation']['tbsHex']],
        'renewal': [SNAPSHOT, RSA_ROOT, bytes.fromhex(stated['publicKeySpkiDerHex'])],
        'checkpoints': [ed25519['publicKeyRawHex'], *CHECKPOINTS.values()]}


def record_case(kind, item):
    raw = decode(item['recordBase64'])
    time = tokens.token(tokens.from_base64(item['token']['tokenDerBase64']), raw,
                        decode(record_form['trustAnchorDerBase64']))
    need(tokens.within_validity(time) and
         tokens.latest_time(time) < tokens.micros('2026-12-02T00:00:00Z'), 'time of the token')
    found = {'operation': records.operation_record, 'renewal': records.renewal_record,
             'checkpoints': records.checkpoint_record}[kind](raw)
    need(found == RECORD_CONTENTS[kind], 'covered content')


def operation_content(evidence, vector=record_content):
    """The bytes that the first token covers, if they hold the listed signature, its key and its content."""
    name = evidence['record']
    raw = operation if name == 'operation' else decode(vector['recordsBase64'][name])
    try:
        held = records.operation_record(raw)
    except Refused:
        held = None
    need(held == RECORD_CONTENTS['operation'], 'covered content')
    return raw


def operation_covered(item):
    """The steps for a preserved signature, without a validation time."""
    if 'evidence' not in item:
        return False
    token = record_content['tokens'][item['evidence']['chain'][0]['token']]['tokenDerBase64']
    try:
        time = tokens.token(tokens.from_base64(token), operation_content(item['evidence']),
                            decode(record_content['rootsDerBase64']['first']))
    except Refused as refusal:
        need(str(refusal) == 'covered content', str(refusal))
        return False
    return (tokens.within_validity(time) and
            tokens.latest_time(time) < tokens.micros(record_content['operationDeadline']))


def operation_signature_at(item, vector=record_content):
    """The signature of the operation record at a validation time."""
    need('evidence' in item, 'no coverage')
    covered = operation_content(item['evidence'], vector)
    facts = revocation_facts(item, item['validationTime'], vector)
    timed_chain(item['evidence'], covered, record_content['operationDeadline'], item['validationTime'],
                vector, facts)
    return 'counts'


def pairs_over(record, vector=caller_pairs, others=()):
    """The vector with the tokens over one record, and the bytes of all its records."""
    listed = vector['tokens'][record]
    held = {name: json.dumps({'format': 'synthetic-token-renewal-record-v1', 'tokenDerBase64': token['tokenDerBase64'],
                              'rootCertificateDerBase64': vector['rootsDerBase64']['root']}, separators=(',', ':')).encode()
            for name, token in listed.items()}
    if others:
        return {**vector, 'tokens': listed, 'recordsBase64': {
            **others, **{name: base64.b64encode(raw).decode() for name, raw in held.items()},
            'unreadable': base64.b64encode(b'{}').decode()}}
    return {**vector, 'recordName': record, 'tokens': listed, 'recordsBase64': {
        name: base64.b64encode(raw).decode() for name, raw in {
            **held, 'unreadable': b'{}', 'operation': operation,
            'previousCheckpoint': covered_bytes(log_coverage, 'previousCheckpoint'),
            'otherKeyAndCheckpoint': decode(rule_order['recordsBase64']['otherKeyAndCheckpoint']),
            'snapshotAndRoot': covered_bytes(renewal, 'snapshotAndRoot')}.items()}}


PAIRS_OVER = {record: pairs_over(record) for record in caller_pairs['tokens']}


def with_records(item):
    """The item with the record of each later token by its name, which is the token that it holds."""
    if 'evidence' not in item:
        return item
    links = [{'token': link['token'], **({'record': link['holds']} if 'holds' in link else {})}
             for link in item['evidence']['chain']]
    return {**item, 'evidence': {**item['evidence'], 'chain': links}}


def pair_result(item):
    """The result of the caller that the item names, for its evidence, time and facts."""
    vector = PAIRS_OVER[item['evidence']['record'] if 'evidence' in item else 'operation']
    item = with_records(item)
    try:
        if item['caller'] == 'rsaToken':
            return first_token_case(item, vector, PAIR_FIRST[item['rsaRoot']])
        if item['caller'] == 'operationSignature':
            return operation_signature_at(item, vector)
        return checkpoint_signature_at(item, item.get('evidence'), CHECKPOINTS[item['signature']], vector)
    except Refused as refusal:
        return PAIR_RULES[str(refusal)]


def pair_run(run):
    """One caller with every combination of the parts over one record, or without evidence."""
    parts = caller_pairs['parts']
    evidences = [{}] if 'record' not in run else [
        {'evidence': {'record': run['record'], 'chain': chain, **anchors}}
        for chain in parts['chains'] for anchors in parts['roots']]
    caller = {name: run[name] for name in ('caller', 'rsaRoot', 'signature') if name in run}
    return pair_counts(pair_result, [{**caller, **evidence, 'validationTime': time, **facts}
                                     for evidence in evidences for time in parts['times'] for facts in parts['facts']])


def pair_counts(result, items):
    """The number of each result and the hash of all, with each token and certificate read once."""
    plain = tokens.token, tokens.certificate
    tokens.token, tokens.certificate = PAIR_READERS
    try:
        found = [result(item) for item in items]
    finally:
        tokens.token, tokens.certificate = plain
    return {'count': len(found), 'results': dict(Counter(found)),
            'sha256': hashlib.sha256('\n'.join(found).encode('utf-8')).hexdigest()}


PAIR_FIRST = {name: first_token(rsa_root({'rsaRoot': name}))
              for name in sorted({run['rsaRoot'] for run in caller_pairs['runs'] if 'rsaRoot' in run})}
PAIR_READERS = remembered(tokens.token), remembered(tokens.certificate)


def key_pair_decision(log, now):
    """The time and the note of the checkpoint that decides, or the reason why there is none; kept for each time."""
    if (log, now) not in KEY_PAIR_DECISIONS:
        try:
            found = log_time_decision(key_end_pairs['parts']['logs'][log], now or log_time['verificationTime'])
        except Refused as refusal:
            found = refusal
        KEY_PAIR_DECISIONS[log, now] = found
    return KEY_PAIR_DECISIONS[log, now]


def key_pair_result(item):
    """The time of a log checkpoint after the end of trust in the log key, with facts about certificates."""
    now, source = item.get('validationTime'), key_end_pairs['parts']['logs'][item['log']]['timeSource']
    item = with_records(item)
    try:
        decided = key_pair_decision(item['log'], now)
        if isinstance(decided, Refused):
            raise Refused(str(decided))
        key = {**log_time['keys'], 'log-test-policy.json': ed25519}[source['key']]['publicKeyRawHex']
        return after_key_end(*decided, key, source, now, item.get('evidence'),
                             KEY_PAIRS_OVER[item['evidence']['record']] if 'evidence' in item else key_end_pairs, item)
    except Refused as refusal:
        return KEY_PAIR_RULES[str(refusal)]


def key_pair_case(item):
    """The result of a case, where the rule of the chain is a member of its own."""
    first, *rule = key_pair_result(item).split(' ')
    need([first, *rule] == [item['expected'], *([item['chainRule']] if 'chainRule' in item else [])], 'another result')
    return first


def key_pair_run(run):
    """One log with every combination of the parts over one record, or with the times alone."""
    parts = key_end_pairs['parts']
    evidences = [{}] if 'record' not in run else [
        {'evidence': {'record': run['record'], 'chain': chain, **anchors}}
        for chain in parts['chains'] for anchors in parts['roots']]
    return pair_counts(key_pair_result, [
        {'log': run['log'], **evidence, **({'validationTime': time} if time else {}), **facts}
        for evidence in evidences for time in parts['times'] for facts in (parts['facts'] if evidence else [{}])])


KEY_PAIR_DECISIONS = {}
KEY_PAIRS_OVER = {record: pairs_over(record, key_end_pairs, {
    'everyCheckpoint': key_end_pairs['recordsBase64']['everyCheckpoint'], 'anotherCheckpoint': key_end['recordsBase64']['anotherTime'],
    'anotherKey': key_end['recordsBase64']['anotherKey'], 'olderFormat': key_end['recordsBase64']['olderFormat']})
    for record in key_end_pairs['tokens']}


def record_content_case(item):
    """Both results for the same evidence."""
    try:
        result = operation_signature_at(item)
    except Refused as refusal:
        result = next(rule for rule in [*record_content['rules'], *token_chain['rules'], *revoked['rules']]
                      if REASONS.get(rule) == str(refusal))
    return {'withoutAValidationTime': operation_covered(item), 'atTheValidationTime': result}


def token_list(vector, items):
    return [token_case(vector, {'id': name, 'token': token}) for name, token in items]


def accuracy_case(item):
    """The result of the vector states whether the latest time is before the deadline."""
    names = {name: value for name, value in item.items() if name != 'result'}
    deadline = accuracy['covered'][item['token']['covered']]['deadline']
    return token_case(accuracy, {**names, 'deadline': deadline}, deadline=item['result'])


def coverage_cases():
    signed = {name: {'covered': None, **token} for name, token in coverage['tokens'].items()}
    before = signed['beforeDeadline']
    other = coverage['unrelatedAnchorDerBase64']
    return [
        *(token_case(coverage, {'id': name, 'token': token},
                     covered=OTHER_OPERATION if name == 'otherSignature' else operation)
          for name, token in signed.items()),
        token_case(coverage, {'id': 'unrelated root', 'error': 'certificate chain',
                              'token': before}, other, operation),
        token_case(coverage, {'id': 'token over the other record', 'error': 'message imprint',
                              'token': signed['otherSignature']}, covered=operation),
    ]


# Times of log checkpoints

def log_time_contents(name):
    """The signature, the public key and the signed content that the covered bytes hold."""
    if name == 'signatureOnly':
        return covered_bytes(log_time, name), None, None
    if name == 'jws':
        content, _, signature = jws.rpartition(b'.')
        return base64.urlsafe_b64decode(signature + b'=='), None, content.hex()
    try:
        signature, key, content = records.operation_record(log_time_bytes(name))
    except Refused:
        raise Refused('covered content') from None
    return bytes.fromhex(signature), key, content


def log_time_bytes(name):
    return covered_bytes(rule_order if name in rule_order['covered'] else log_time, name)


def log_time_case(item):
    log_time_decision(item, item.get('verificationTime', log_time['verificationTime']))


def log_time_decision(item, verification_time):
    """The six conditions; returns the time and the note of the checkpoint that decides."""
    source, name = item['timeSource'], item['proof']
    if name == 'log-proof.json':
        covered, policy, scheme = 'jws', ed25519, 'ed25519-external'
    else:
        stated, scheme = {**log_time['proofs'], **rule_order['proofs']}[name], 'ml-dsa-87'
        covered, policy = stated['covered'], log_time['keys']['log']
    keys = {**log_time['keys'], 'log-test-policy.json': ed25519}
    need(source is not None and
         keys[source['key']]['publicKeyRawHex'] == policy['publicKeyRawHex'], 'no time source')
    need(source['operatorIndependent'], 'operator')
    need(scheme == 'ml-dsa-87', 'time of an Ed25519 log')
    need('accuracyMicros' in source, 'no accuracy')
    need(source['accuracyMicros'] >= 1000000, 'accuracy of the log')
    policy = {**policy, 'signatureScheme': scheme, 'origin': log_time['origin'],
              'keyName': log_time['origin'],
              'at': tokens.micros(verification_time) // 1000000}
    names = ('entryIndex', 'inclusionPathHex', 'consistencyPathHex')
    proof = {**{name: stated[name] for name in names},
             'checkpointNote': decode(stated['checkpointNoteBase64']),
             'entryBundle': decode(stated['entryBundleBase64']),
             'levelZeroTile': decode(stated['levelZeroTileBase64'])}
    logged = jws if covered == 'jws' else log_time_bytes(covered)
    entry = reader.log_entry if covered == 'jws' else reader.record_entry
    previous = decode(stated['previousCheckpointBase64'])
    result = reader.log_proof(logged, proof, policy, previous, entry)
    signature, key, content = log_time_contents(covered)
    listed = json.loads(operation)
    expected = (listed['signingOperation']['signatureHex'],
                listed['keyGeneration']['cosePublicKeyHex'], listed['signingOperation']['tbsHex'])
    if covered == 'jws':
        signed = load('optional-jws.json')
        expected = (signed['signatureHex'], signed['publicKeySpkiDerHex'],
                    signed['signingInputAscii'].encode('ascii').hex())
    need((signature.hex(), key, content) == expected, 'covered content')
    size, time, note = result['from'] if result['index'] < result['from'][0] else result['to']
    latest = time * 1000000 + source['accuracyMicros']
    need(latest < tokens.micros(log_time['classicalDeadline']), 'deadline')
    return time * 1000000, note


def key_end_case(item):
    """The section on the time of a checkpoint after the end of trust in the log key."""
    source, now = item['timeSource'], item.get('validationTime')
    time, note = log_time_decision(item, now or log_time['verificationTime'])
    return after_key_end(time, note, log_time['keys'][source['key']]['publicKeyRawHex'], source,
                         now, item.get('evidence'), stated=item)


def after_key_end(time, note, log_key, source, now, evidence, vector=key_end, stated=None):
    """The rules on the end of trust in the key that signed the time. stated has the facts, if any."""
    if 'trustedUntil' not in source:
        return 'counts'
    need(now is not None, 'no validation time')
    if tokens.micros(now) <= tokens.micros(source['trustedUntil']):
        return 'counts'
    need(evidence is not None, 'no token after the end of the log key')

    def covered(name):
        return operation if name == 'operation' else decode(vector['recordsBase64'][name])
    try:
        key, *notes = records.checkpoint_record(covered(evidence['record']),
                                                'synthetic-log-time-record-v1')
    except Refused:
        raise Refused('log time record') from None
    need(key == log_key, 'log key in the record')
    need(note in notes, 'checkpoint in the record')
    try:
        facts = revocation_facts(stated or {}, now, vector)
        latest = timed_chain(evidence, covered(evidence['record']), source['trustedUntil'], now, vector, facts)
    except Refused as refusal:
        raise Refused(f'chain, {refusal}') from None
    need(time <= latest, 'checkpoint later than its token')
    return 'counts'


def stored_case(name):
    return next(case for group in ('older', 'changes') for case in record_older[group]
                if case['id'] == name)


def stored_end_case(item, vector=key_end):
    """The same rules for a stored proof and for each key of a key change."""
    used = stored_case(item['use'])
    if 'proof' in item:
        used = {**used, **{name: {**used[name], 'proof': item['proof']} for name in ('oldKey', 'newKey')}}
    now, results = item['validationTime'], {}
    steps = {name: record_older_step(used, name, now) for name in ('oldKey', 'newKey')
             if name in used}
    if 'newKey' in steps:
        steps = reader.key_change(steps['oldKey'], steps['newKey'])
    for name, result in steps.items():
        key = {'oldKey': 'old', 'newKey': 'new'}[name]
        source = item['sources'][key]
        results[name] = key_coverage(result, source)
        if results[name] != 'counts':
            continue
        _, time, note = result['from'] if result['index'] < result['from'][0] else result['to']
        try:
            after_key_end(time * 1000000, note, record_older['keys'][key]['publicKeyRawHex'],
                          source, now, item.get('evidence'), vector)
        except Refused as refusal:
            results[name] = next(rule for rule in key_end['rules']
                                 if REASONS.get(rule) == str(refusal))
    return results


def record_older_step(item, name, at=record_older['verificationTime']):
    key, step = {'oldKey': 'old', 'newKey': 'new'}[name], item[name]
    stated = record_older['proofs'][step['proof']]
    first, last = (decode(record_older['notes'][step[at]]) for at in ('from', 'to'))
    path = record_older['consistencyPathsHex'][f'{tree_size(first)}-{tree_size(last)}']
    policy = {**record_older['keys'][key], 'signatureScheme': 'ml-dsa-87',
              'origin': record_older['origin'], 'keyName': record_older['origin'],
              'at': tokens.micros(at) // 1000000}
    proof = {'entryIndex': item.get('entryIndex', stated['entryIndex']),
             'entryBundle': decode(stated['entryBundleBase64']),
             'levelZeroTile': decode(stated['levelZeroTileBase64']),
             'inclusionPathHex': stated['inclusionPathHex'], 'consistencyPathHex': path}
    logged = {'operation': operation, 'jws': jws}[item['covered']]
    entry = {'record': reader.record_entry, 'jws': reader.log_entry}[item['function']]
    if step['call'] == 'older':
        return reader.older_log_proof(logged, {**proof, 'checkpointNote': first}, path, policy,
                                      last, entry)
    return reader.log_proof(logged, {**proof, 'checkpointNote': last}, policy, first, entry)


def key_coverage(result, source):
    """The first reason why the time of one key does not cover the signature, or counts."""
    if source is None:
        return 'not-a-time-source'
    if not source['operatorIndependent']:
        return 'operator-not-independent'
    if 'accuracyMicros' not in source:
        return 'accuracy-not-configured'
    if source['accuracyMicros'] < 1000000:
        return 'accuracy-below-one-second'
    size, time, _ = result['from'] if result['index'] < result['from'][0] else result['to']
    before = time * 1000000 + source['accuracyMicros'] < tokens.micros(
        record_older['classicalDeadline'])
    return 'counts' if before else 'not-before-the-deadline'


def record_older_case(item):
    old = record_older_step(item, 'oldKey')
    if 'newKey' not in item:
        return key_coverage(old, item['sources']['old'])
    results = reader.key_change(old, record_older_step(item, 'newKey'))
    return {'oldKey': key_coverage(results['oldKey'], item['sources']['old']),
            'newKey': key_coverage(results['newKey'], item['sources']['new'])}


def rule_order_chain(item):
    """A chain of an earlier vector, perhaps with the one record that the new vector adds."""
    source, deadline = {'timestamp-token-chain.json': (token_chain, 'classicalDeadline'),
                        'timestamp-certificate-revoked.json': (revoked, 'operationDeadline')}[item['vector']]
    source = {**source, 'recordsBase64': {**source['recordsBase64'], **rule_order['recordsBase64']}}
    facts = revocation_facts(item, item['validationTime'], source)
    return token_chain_case({**item, **item['evidence']}, source, deadline, facts)


RECORD_CONTENTS = record_contents()


def changed_root_case(item):
    """The first token of the form vector under a changed copy of its root."""
    root = decode(token_form['trustAnchorDerBase64'])
    for change in reversed(item['changes']):
        root = (root[:change['at']] + bytes.fromhex(change['insertHex']) +
                root[change['at'] + change['remove']:])
    result = tokens.token(decode(token_form['read'][0]['token']['tokenDerBase64']), operation, root)
    if 'validity' in item:
        times = [tokens.micros(time) for time in item['validity']]
        assert result['validity'][1] == times, item['id']
    return 'read'


def certificate_form_case(item):
    tokens.token(decode(certificate_form['tokens'][item['token']]['tokenDerBase64']), operation,
                 decode(certificate_form['rootsDerBase64'][item['root']]))
    return 'read'


def attribute_case(item):
    found = tokens.token(decode(item['tokenDerBase64']), operation,
                         decode(signed_attributes['rootDerBase64']))
    if found['genTime'] != item['genTime']:
        raise SystemExit('another time')
    return 'read'


def critical_case(item, vector=critical):
    tokens.token(decode(vector['tokens'][item['token']]['tokenDerBase64']), operation,
                 decode(vector['rootsDerBase64'][item['root']]))
    return 'read'


def token_version_case(item):
    """A token of the vector, or the first one with the changes of the item."""
    stated = token_versions['tokens'][item.get('token', 'right-versions-and-order')]
    tokens.token(with_changes(decode(stated['tokenDerBase64']), item.get('changes', [])), operation,
                 decode(token_versions['rootsDerBase64']['root']))
    return 'read'


def usage_root_case(item):
    """The first token of the vector under a root with the changes of the item."""
    tokens.token(decode(usage_encoding['tokens']['digital-signature']['tokenDerBase64']), operation,
                 with_changes(decode(usage_encoding['rootsDerBase64']['root']), item['changes']))
    return 'read'


def rsa_tst_info_case(item):
    stored = next(case for case in rsa['cases'] if case['id'] == 'stored-response')
    signer = tokens.token_certificate(decode(rsa['rootsDerBase64']['signer']), 'signer', rsa=True)
    responses.tst_info(bytes.fromhex(item['tstInfoHex']),
                       decode(rsa['coveredBase64'][stored['covered']]), signer['subject'])
    return 'read'


def token_value_case(item):
    """A token of the vector, with the changes of the item if it has any."""
    tokens.token(with_changes(decode(token_values['tokens'][item['token']]['tokenDerBase64']),
                              item.get('changes', [])), operation,
                 decode(token_values['rootsDerBase64']['root']))
    return 'read'


def rsa_certificate_case(item):
    tokens.token_certificate(with_changes(decode(rsa['rootsDerBase64']['signer']), item['changes']),
                             'RSA certificate chain', rsa=True)
    return 'read'


# Rule names and error texts of the vectors, with the reasons that this reader gives.
REASONS = {
    'algorithm-list': 'algorithm list', 'algorithm-list-children': 'algorithm list',
    'algorithm-long': 'algorithm', 'artifact-bytes': 'artifact size',
    'artifact-form': 'JSON object|artifact format|artifact index|path node',
    'byte-string-content': 'byte string content', 'byte-string-length': 'CBOR end',
    'byte-string-type': 'byte string type', 'child-index': 'matrix index',
    'control-character': 'control character', 'ed25519-key-hex': 'key', 'entry-index': 'entry index',
    'entry-length-field': 'entry length field', 'framing-end': 'map end', 'jws-ascii': 'JWS bytes',
    'key-id-hex': 'key ID', 'later-field': 'later field',
    'later-length-field': 'later length field', 'later-request-first': 'later request',
    'later-snapshot': 'later snapshot', 'map-key': 'map key', 'map-size': 'map size',
    'matrix-range': 'matrix range', 'ml-dsa-87-key-hex': 'key', 'node-hex': 'path node',
    'note-base64': 'base64', 'note-bytes': 'note size', 'note-end': 'note form', 'origin': 'origin',
    'origin-length': 'origin length', 'outer-base64': 'base64',
    'outer-shape': 'record names|record format', 'outer-string': 'JSON',
    'outer-syntax': 'JSON|JSON object', 'outer-trailing': 'JSON',
    'outer-value': 'base64|depth of a document',
    'parent-index': 'matrix index', 'path-array': 'path node',
    'proof-and-policy': 'proof and policy', 'root-base64': 'root base64',
    'root-length': 'root length', 'signature-base64': 'signature base64',
    'signature-count': 'signature count', 'signature-key-id': 'signature length',
    'signature-line': 'signature line|key name form', 'size-decimal': 'size form', 'size-range': 'size range',
    'support-argument': 'CBOR argument|CBOR end', 'support-array': 'support array',
    'support-canonical': 'support integer', 'support-complete': 'support list',
    'support-item': 'CBOR end', 'support-list': 'support list',
    'support-negative': 'support integer', 'support-request': 'map key|map end',
    'support-type': 'support type', 'text-lines': 'text lines',
    'timestamp-future': 'timestamp future', 'trusted-signature': 'signature length',
    # log-ml-dsa-87-checkpoint-rejections.json
    'checkpoint-order': 'checkpoint order', 'duplicate-identity': 'repeated signature',
    'invalid-signature': 'signature', 'key-size': 'key',
    'no-trusted-signature': 'no trusted signature', 'timestamp-zero': 'timestamp zero',
    # The error texts of the other log vectors
    'Accepted checkpoint is not larger than the checkpoint of the proof':
        'accepted checkpoint is not larger',
    'Checkpoint consistency proof failed': 'consistency',
    'Checkpoint size must be a positive safe integer': 'size range',
    'Inclusion path does not reach signed checkpoint root': 'root from the entry',
    'Invalid trusted checkpoint signature': 'signature',
    'Level-zero full tile has wrong width': 'tile length',
    'Level-zero partial tile has wrong width': 'tile length',
    'Logged entry differs from the complete JWS digest entry': 'entry of the JWS',
    'Long consistency path': 'consistency path length',
    'ML-DSA-87 checkpoint of the proof is later than the accepted checkpoint': 'checkpoint order',
    'No trusted checkpoint signature': 'no trusted signature',
    'Previous ML-DSA-87 checkpoint is later than the current checkpoint': 'checkpoint order',
    'Previous checkpoint is larger than the current checkpoint': 'previous checkpoint is larger',
    'Short consistency path': 'consistency path length',
    'Short inclusion path': 'inclusion path length',
    'Tile does not reach signed checkpoint root': 'root from the tile',
    'The two steps of a log key change do not share one checkpoint': 'common checkpoint',
    'Old log key signed a smaller tree later than the new log key signed a larger tree':
        'order across the keys',
    # log-time-coverage.json
    'accuracy-below-one-second': 'accuracy of the log', 'accuracy-not-configured': 'no accuracy',
    'content-not-covered': 'covered content', 'not-a-time-source': 'no time source',
    'not-before-the-deadline': 'deadline', 'not-ml-dsa-87': 'time of an Ed25519 log',
    'operator-not-independent': 'operator', 'proof-refused': 'timestamp zero|timestamp future|consistency',
    'record-length': 'record size',
    # log-record-older.json
    'accepted-not-larger': 'accepted checkpoint is not larger',
    'another-entry': 'entry of the JWS', 'common-checkpoint': 'common checkpoint',
    'consistency': 'consistency', 'order-across-keys': 'order across the keys',
    # covered-record-form.json
    'record-utf-8': 'UTF-8 of a record', 'record-bom': 'start of a record',
    'record-json': 'JSON of a record', 'record-object': 'object of a record',
    'record-repeated-name': 'repeated name in a record', 'record-hex': 'hex in a record',
    'record-base64': 'base64 in a record', 'record-format': 'format of a record',
    'record-array': 'array in a record',
    # record-form-boundaries.json and log-older-proof-small-trees.json
    'outer-repeated-name': 'repeated name', 'outer-log-without-response': 'log without response',
    'outer-bom': 'JSON', 'later-format': 'later format', 'later-trailing': 'later end',
    'later-snapshot-fields': 'later snapshot fields', 'consistency-node': 'path node',
    # The five Ed25519 vectors
    **{f'{name} public key {text}': reason for name in ('synthetic COSE_Key', 'trusted log') for text, reason in
       (('has small order', 'key of small order'), ('is not a canonical Ed25519 point', 'key encoding'))},
    'ed25519-encoding': 'key encoding', 'ed25519-small-order': 'key of small order',
    'ed25519-key-length': 'key length', 'cose-key-shape': 'COSE key form', 'lowercase-hex': 'hex',
    # source-v6-cbor-head-forms.json
    'cbor-head byte-string-type': 'CBOR argument|CBOR shortest form',
    'byte-string-shortest': 'CBOR shortest form', 'support-shortest': 'CBOR shortest form',
    'support-key': 'map key',
    # log-proof-artifact-forms.json
    'stored artifact-form': 'artifact rendering|artifact index', 'entry': 'entry of the JWS',
    'tile': 'tile content', 'inclusion-path': 'root from the entry',
    'consistency-path': 'consistency',
    # record-reader-boundaries.json
    'record-depth': 'depth of a document', 'outer-names': 'record names',
    'artifact-depth': 'depth of a document', 'artifact-index': 'artifact index',
    'artifact-format': 'artifact format', 'artifact-base64': 'base64',
    'artifact-path': 'path node', 'checkpoint-size': 'note size', 'entry-count': 'entry count',
    'tile-width': 'tile length', 'log-scheme': 'log scheme', 'log-key-id': 'key ID',
    'log-key': 'key',
    # support-list-length.json
    'support-list-length': 'support list length',
    # timestamp-token-chain.json
    'no-token': 'empty chain', 'renewal-record': 'renewal record',
    'token-not-covered': 'renewed token', 'root-not-trusted': 'trust anchor',
    'token-not-verified': 'token of the chain',
    'outside-its-certificates': 'certificate validity', 'after-the-deadline': 'deadline',
    'renewed-too-late': 'late renewal', 'earlier-than-the-renewed-token': 'order of the tokens',
    'before-the-last-token': 'validation before the token',
    'certificates-ended': 'end of the certificates',
    # log-time-after-key-end.json; the rule of the chain follows the name token-chain
    'no-validation-time': 'no validation time',
    'log-key-ended': 'no token after the end of the log key', 'time-record': 'log time record',
    'log-key-not-covered': 'log key in the record',
    'checkpoint-not-covered': 'checkpoint in the record',
    'token-chain after-the-deadline': 'chain, deadline',
    'token-chain certificates-ended': 'chain, end of the certificates',
    'token-chain root-not-trusted': 'chain, trust anchor',
    'token-chain token-not-verified': 'chain, token of the chain',
    'checkpoint-after-the-token': 'checkpoint later than its token',
    # timestamp-certificate-revoked.json
    'revocation-form': 'form of the revocations',
    'token-after-revocation': 'token after the revocation',
    'not-renewed-before-revocation': 'renewal before the revocation',
    # timestamp-signer-certificate.json
    'signer-name': 'signer name', 'repeated-attribute': 'repeated attribute',
    'attribute-values': 'attribute values', 'algorithm-protection': 'algorithm protection',
    'no-identifier': 'no certificate identifier',
    'identifier-form': 'certificate identifier form',
    'other-certificate': 'identifier of another certificate',
    'identifier-name': 'name in the certificate identifier',
    # timestamp-certificate-purpose.json
    'key-purpose': 'certificate purpose', 'key-usage': 'certificate key usage',
    # timestamp-certificate-form.json
    'root-form': 'root certificate form', 'signer-form': 'signer certificate form',
    'certificate-chain': 'certificate chain', 'message-digest': 'message digest',
    'gen-time': 'genTime',
    # classical-evidence-at-a-validation-time.json
    'before-the-first-token': 'validation before the RSA token',
    'no-renewal': 'RSA token without a renewal',
    'snapshot-not-covered': 'snapshot in the record', 'root-not-covered': 'RSA root in the record',
    'earlier-than-the-first-token': 'renewal before the RSA token',
    'no-coverage': 'no coverage', 'checkpoint-record': 'checkpoint record',
    # jws-signature-at-a-validation-time.json
    'jws-key-not-covered': 'JWS key in the record',
    # jws-verification.json
    'jws-not-read': 'JWS form', 'jws-not-verified': 'JWS signature',
    # rsa-timestamp-response.json; the word rsa comes before the rule
    'rsa response-form': 'response form', 'rsa status': 'response status',
    'rsa no-token': 'response without a token', 'rsa token-form': 'RSA token form',
    'rsa signer-algorithm': 'RSA signer algorithm',
    'rsa certificate-purpose': 'RSA certificate purpose',
    'rsa certificate-chain': 'RSA certificate chain', 'rsa signer-name': 'RSA signer name',
    'rsa signed-attributes': 'RSA signed attributes',
    'rsa message-digest': 'RSA message digest',
    'rsa certificate-identifier': 'RSA certificate identifier', 'rsa signature': 'RSA signature',
    'rsa imprint': 'RSA imprint', 'rsa request-form': 'request form',
    'rsa request-imprint': 'imprint of the request', 'rsa request-nonce': 'nonce of the request',
    'rsa request-policy': 'policy of the request',
    # timestamp-token-versions.json
    'signed-data-version': 'signed data version', 'signer-version': 'signer version',
    'tst-info-version': 'TSTInfo version', 'attribute-order': 'attribute order',
    'rsa attribute-order': 'RSA attribute order',
    # rsa-timestamp-certificate-validity.json
    'first-token-outside-its-certificates': 'validity of the RSA certificates',
    # timestamp-token-values.json
    'token-form': 'TSTInfo fields', 'signature': 'token signature', 'rsa tsa-name': 'RSA tsa name',
    # Timestamp tokens: rule names, then the error texts of the older vectors
    'outside-the-validity-period': 'certificate validity',
    'token-attribute-tag': 'attribute form', 'token-certificates': 'certificates',
    'token-content-info-tag': 'token form', 'token-crls': 'CRL field',
    'token-extensions': 'extensions', 'token-imprint-algorithm': 'imprint algorithm',
    'token-nonce': 'nonce', 'token-one-signer': 'one signer',
    'token-signer-algorithm': 'signer algorithm', 'token-signer-identifier': 'signer identifier',
    'token-tag-form': 'tag form', 'token-tsa': 'tsa',
    'token-unsigned-attributes': 'unsigned attributes',
    'DER minimal integer': 'accuracy integer', 'DER structure': 'ordering|signed content',
    'accuracy field order': 'accuracy order', 'accuracy range': 'accuracy range',
    'accuracy seconds': 'accuracy range', 'certificate chain': 'certificate chain',
    'content-type attribute': 'content type attribute', 'genTime': 'genTime',
    'message imprint': 'imprint', 'repeated attribute': 'repeated attribute',
}
# Inputs that break two rules. The reader reports the other rule than the vector.
TWO_RULES = {
    ('input-form-rejections.json', 'origin-of-256-bytes'): 'origin',
    ('log-ml-dsa-87-checkpoint-rejections.json', 'ml-dsa-44-signature'): 'signature length',
    ('log-larger-tree.json', 'small-tree-another-entry-replaced-and-short-path'):
        'inclusion path length',
}

GROUPS = {
    'input-form-rejections.json': (form, {
        'checkpointNotes': form_checkpoint, 'logInputs': form_log_input,
        'entries': lambda item: reader.log_entry(bytes.fromhex(item['hex'])),
        'proofArtifacts': artifact, 'outerRecords': outer,
        'laterRecords': lambda item: reader.later_record(decode(item['base64'])),
        'cbor': cbor, 'supportLists': lambda item: reader.supported_pairs(item['list']),
        'tokens': lambda item: read_token(token_case(form, item)),
    }, ['attestationFormats', 'conditionalArgs', 'operations', 'spkiKeys']),
    'accepted-input-limits.json': (limits, {
        'checkpoints': limit_checkpoint, 'proofArtifacts': artifact,
        'outerRecords': lambda item: {'compactJwsHex': outer(item)[0].hex()},
        'cbor': cbor, 'supportLists': lambda item: reader.supported_pairs(item['list']),
        'conditionalArgs': lambda item: reader.algorithm(item['alg']),
        'tokens': lambda item: read_token(token_case(limits, item)),
    }, ['attestationGate', 'operations', 'derLengths']),
    'log-ml-dsa-87-checkpoint-rejections.json': (rejections, {'cases': rejection_case}, []),
    'log-signature-transition.json': ({'steps': [
        {'id': f'{case["id"]} {step}', 'step': step, 'case': case, 'expected': case[step]}
        for case in transition['cases']
        for step in ('ed25519From3To5', 'ed25519From5To7', 'mlDsa87From5To7')]},
        {'steps': transition_step}, []),
    'log-equal-size-checkpoint.json': (equal, {'cases': equal_case}, []),
    'log-larger-tree.json': (larger, {'accepted': larger_case, 'rejected': larger_change},
                             ['largeSiblingLabels']),
    'log-older-proof.json': (older, {'accepted': older_case, 'rejected': older_case}, []),
    'log-key-change.json': ({'cases': [
        {'id': f'{case["id"]} {part}', 'part': part, 'case': case, 'expected': expected}
        for case in key_change['cases'] for part, expected in case['expected'].items()]},
        {'cases': key_change_case}, []),
    'timestamp-token-fields.json': (
        token_fields, {'tokens': lambda item: read_token(token_case(token_fields, item))}, []),
    'timestamp-token-not-read.json': ({
        **{group: [{**item, 'result': 'refused', 'rule': item['expected']} for item in not_read[group]]
           for group in ('cases', 'algorithms')},
        'fieldTokens': [{'id': item['id'], 'token': item['token'], **({'result': 'accepted'} if item['id'] == 'control'
                         else {'result': 'refused', 'rule': 'token-not-verified'})} for item in token_fields['tokens']]},
        {'cases': not_read_case, 'algorithms': algorithm_case, 'fieldTokens': field_token_case}, []),
    'support-list-length.json': (
        support_length, {'supportLists': lambda item: reader.supported_pairs(item['list']) and None}, []),
    'timestamp-token-form.json': ({
        'read': [token_case(token_form, item, latestTime=tokens.micros(item['latestTime']))
                 for item in token_form['read']],
        'refused': [token_case(token_form, item) for item in token_form['refused']],
        'refusedAnchors': [
            token_case(token_form, {**item, 'token': token_form['read'][0]['token']},
                       item['anchorDerBase64']) for item in token_form['refusedAnchors']],
        'others': token_list(token_form, [
            *token_form['renewals'].items(),
            ('changedSignatureLine', token_form['changedSignatureLine'])]),
    }, dict.fromkeys(['read', 'refused', 'refusedAnchors', 'others'], read_token), []),
    'timestamp-accuracy.json': ({
        'cases': [accuracy_case(item) for item in accuracy['cases']],
        'refused': [token_case(accuracy, item) for item in accuracy['refused']],
    }, {'cases': read_token, 'refused': read_token}, []),
    'timestamp-coverage.json': ({'tokens': coverage_cases()}, {'tokens': read_token}, []),
    'first-token-renewal.json': ({
        'tokens': token_list(renewal, renewal['tokens'].items()),
        'cases': [{**item, 'result': 'accepted', 'expected': {
            name: item[name] for name in ('firstToken', 'jwsSignature')}} for item in renewal['cases']],
    }, {'tokens': read_token, 'cases': renewal_case}, []),
    'log-checkpoint-coverage.json': ({
        'tokens': token_list(log_coverage, log_coverage['tokens'].items()),
        'cases': [{**item, 'result': 'accepted', 'expected': item['counts']}
                  for item in log_coverage['cases']],
    }, {'tokens': read_token, 'cases': checkpoint_coverage_case}, []),
    'rsa-timestamp-response.json': ({
        group: [{**item, 'result': 'accepted'} if item['expected'] == 'counts' else
                {**item, 'result': 'refused', 'rule': 'rsa ' + item['expected']}
                for item in items]
        for group, items in (('cases', rsa['cases']), ('forms', map(response_form, rsa['forms'])))
    }, {'cases': response_case, 'forms': response_case}, []),
    'timestamp-certificate-validity.json': ({
        'cases': [{**item, 'result': 'accepted'} if item['expected'] == 'counts' else
                  {**item, 'result': 'refused', 'rule': item['expected']}
                  for item in validity['cases']],
        'otherTokens': [{**item, 'result': 'accepted'} if item['withinValidity'] else
                        {**item, 'result': 'refused', 'rule': 'outside-the-validity-period'}
                        for item in validity['otherTokens']],
    }, {'cases': lambda item: validity_case(item) or 'counts', 'otherTokens': validity_case}, []),
    'timestamp-token-chain.json': ({
        'cases': [{**item, 'result': 'accepted'} if item['expected'] == 'counts' else
                  {**item, 'result': 'refused', 'rule': item['expected']}
                  for item in token_chain['cases']],
    }, {'cases': token_chain_case}, []),
    'log-time-after-key-end.json': ({
        'cases': [{**item, 'result': 'accepted'} if item['expected'] == 'counts' else
                  {**item, 'result': 'refused',
                   'rule': ' '.join(filter(None, [item['expected'], item.get('chainRule')]))}
                  for item in key_end['cases']],
        'stored': [{**item, 'result': 'accepted'} for item in key_end['stored']],
    }, {'cases': key_end_case, 'stored': stored_end_case}, []),
    'timestamp-certificate-revoked.json': ({
        **{group: [{**item, 'result': 'accepted'} if item['expected'] == 'counts' else
                   {**item, 'result': 'refused', 'rule': item['expected']}
                   for item in revoked[group]] for group in ('chains', 'firstToken')},
        'checkpoints': [{**item, 'result': 'accepted'} for item in revoked['checkpoints']],
    }, {'chains': revoked_chain_case, 'firstToken': lambda item: first_token_case(item, revoked),
        'checkpoints': lambda item: checkpoint_time_case(item, revoked)}, []),
    'timestamp-signer-certificate.json': ({
        group: [{**item, 'result': 'accepted'} if item['expected'] in ('read', 'counts') else
                {**item, 'result': 'refused', 'rule': item['expected']}
                for item in signer_certificate[group]] for group in ('cases', 'chains')
    }, {'cases': signer_certificate_case,
        'chains': lambda item: revoked_chain_case(item, signer_certificate)}, []),
    'timestamp-certificate-purpose.json': ({
        **{group: [{**item, 'result': 'accepted'} if item['expected'] in ('read', 'counts') else
                   {**item, 'result': 'refused', 'rule': item['expected']}
                   for item in purpose[group]] for group in ('forms', 'cases', 'chains')},
        'rsa': [{**item, 'result': 'refused', 'rule': 'rsa ' + item['expected']}
                for item in map(response_form, purpose['rsa'])],
    }, {'forms': lambda item: tokens.for_timestamping(
            bytes.fromhex(item['afterPublicKeyHex'])) or 'read',
        'cases': lambda item: signer_certificate_case(item, purpose),
        'chains': lambda item: revoked_chain_case(item, purpose), 'rsa': response_case}, []),
    'timestamp-certificate-form.json': ({
        group: [{**item, 'result': 'accepted'} if item['expected'] == 'read' else
                {**item, 'result': 'refused', 'rule': item['expected']}
                for item in certificate_form[group]] for group in ('roots', 'cases')
    }, {'roots': changed_root_case, 'cases': certificate_form_case}, []),
    'rsa-timestamp-root-form.json': ({
        group: [{**item, 'in': 'root' if group == 'roots' else 'response',
                 **({'result': 'accepted'} if item['expected'] == 'read' else
                    {'result': 'refused', 'rule': 'rsa ' + item['expected']})}
                for item in rsa_root_form[group]] for group in ('roots', 'pairs', 'responses')
    }, {'roots': rsa_root_form_case, 'pairs': rsa_pair_case, 'responses': rsa_root_case}, []),
    'rsa-timestamp-key-exponent.json': ({
        group: [{**item, 'in': {'roots': 'root', 'signers': 'signer'}.get(group),
                 **({'result': 'accepted'} if item['expected'] == 'read' else
                    {'result': 'refused', 'rule': 'rsa ' + item['expected']})}
                for item in rsa_exponent[group]] for group in ('roots', 'signers', 'responses')
    } | {'superseded': rsa_exponent['superseded']}, {
        'roots': rsa_exponent_form_case, 'signers': rsa_exponent_form_case, 'responses': rsa_exponent_response_case}, ['superseded']),
    'timestamp-certificate-critical-extension.json': ({
        group: [{**item, 'in': 'root' if group == 'rsaRoots' else 'response',
                 **({'result': 'accepted'} if item['expected'] in ('read', 'counts') else
                    {'result': 'refused',
                     'rule': ('rsa ' if group.startswith('rsa') else '') + item['expected']})}
                for item in critical[group]]
        for group in ('cases', 'chains', 'forms', 'rsaRoots', 'rsaResponses')
    } | {'superseded': critical['superseded']}, {
        'cases': critical_case, 'chains': lambda item: revoked_chain_case(item, critical),
        'forms': lambda item: tokens.for_timestamping(
            bytes.fromhex(item['afterPublicKeyHex'])) or 'read',
        'rsaRoots': rsa_root_case, 'rsaResponses': rsa_root_case}, ['superseded']),
    'timestamp-certificate-key-usage.json': ({
        group: [{**item, 'in': 'response',
                 **({'result': 'accepted'} if item['expected'] in ('read', 'counts') else
                    {'result': 'refused',
                     'rule': ('rsa ' if group == 'rsa' else '') + item['expected']})}
                for item in key_usage[group]] for group in ('forms', 'cases', 'chains', 'rsa')
    } | {'superseded': key_usage['superseded']}, {
        'forms': lambda item: tokens.for_timestamping(
            bytes.fromhex(item['afterPublicKeyHex'])) or 'read',
        'cases': lambda item: critical_case(item, key_usage),
        'chains': lambda item: revoked_chain_case(item, key_usage), 'rsa': rsa_root_case},
        ['superseded']),
    'timestamp-token-versions.json': ({
        group: [{**item, 'in': 'response',
                 **({'result': 'accepted'} if item['expected'] in ('read', 'counts') else
                    {'result': 'refused',
                     'rule': ('rsa ' if group.startswith('rsa') else '') + item['expected']})}
                for item in token_versions[group]]
        for group in ('cases', 'changed', 'chains', 'firstLinks', 'rsa', 'rsaTstInfos')
    } | {'superseded': token_versions['superseded']}, {
        'cases': token_version_case, 'changed': token_version_case,
        'chains': lambda item: revoked_chain_case(item, token_versions),
        'firstLinks': lambda item: token_chain_case(item, token_versions, 'operationDeadline'),
        'rsa': rsa_root_case, 'rsaTstInfos': rsa_tst_info_case}, ['superseded']),
    'rsa-timestamp-certificate-validity.json': ({
        'cases': [{**item, 'result': 'accepted'} if item['expected'] == 'counts' else
                  {**item, 'result': 'refused', 'rule': item['expected']}
                  for item in rsa_validity['cases']],
        **{group: [{**item, 'result': 'accepted'} for item in rsa_validity[group]]
           for group in ('withoutValidationTime', 'periods')},
    }, {'cases': lambda item: first_token_case(item, rsa_validity),
        'withoutValidationTime': rsa_validity_case, 'periods': rsa_period_case}, []),
    'timestamp-certificate-no-revocation-extension.json': ({
        'cases': [{**item, **({'result': 'accepted'} if item['expected'] == 'read' else
                              {'result': 'refused', 'rule': ('rsa ' if 'rsaRoot' in item else '') +
                               item['expected']})} for item in no_revocation['cases']],
    }, {'cases': no_revocation_case}, []),
    'timestamp-token-values.json': ({
        group: [{**item, 'in': 'response',
                 **({'result': 'accepted'} if item['expected'] in ('read', 'counts') else
                    {'result': 'refused',
                     'rule': ('rsa ' if group.startswith('rsa') else '') + item['expected']})}
                for item in token_values[group]]
        for group in ('cases', 'changed', 'chains', 'rsaTstInfos', 'rsa', 'rsaCertificates')
    }, {
        'cases': token_value_case, 'changed': token_value_case,
        'chains': lambda item: revoked_chain_case(item, token_values),
        'rsaTstInfos': rsa_tst_info_case, 'rsa': lambda item: rsa_root_case(item) and 'counts',
        'rsaCertificates': rsa_certificate_case}, []),
    'timestamp-key-usage-encoding.json': ({
        group: [{**item, 'root': 'root', 'in': 'root' if group == 'rsaRoots' else 'response',
                 **({'result': 'accepted'} if item['expected'] in ('read', 'counts') else
                    {'result': 'refused',
                     'rule': ('rsa ' if group.startswith('rsa') else '') + item['expected']})}
                for item in usage_encoding[group]]
        for group in ('forms', 'cases', 'chains', 'roots', 'rsaRoots', 'rsa')
    } | {'superseded': usage_encoding['superseded']}, {
        'forms': lambda item: tokens.for_timestamping(
            bytes.fromhex(item['afterPublicKeyHex'])) or 'read',
        'cases': lambda item: critical_case(item, usage_encoding),
        'chains': lambda item: revoked_chain_case(item, usage_encoding),
        'roots': usage_root_case, 'rsaRoots': rsa_root_case, 'rsa': rsa_root_case},
        ['superseded']),
    'timestamp-signed-attributes.json': ({
        group: [{**item, 'in': 'response',
                 **({'result': 'accepted'} if item['expected'] == 'read' else
                    {'result': 'refused',
                     'rule': ('rsa ' if group == 'rsa' else '') + item['expected']})}
                for item in signed_attributes[group]] for group in ('cases', 'rsa')
    } | {'superseded': signed_attributes['superseded']},
        {'cases': attribute_case, 'rsa': rsa_root_case}, ['superseded']),
    'classical-evidence-at-a-validation-time.json': ({
        'firstToken': [{**item, 'result': 'accepted'} if item['expected'] == 'counts' else
                       {**item, 'result': 'refused', 'rule': item['expected']}
                       for item in timed['firstToken']],
        'checkpoints': [{**item, 'result': 'accepted'} for item in timed['checkpoints']],
    }, {'firstToken': first_token_case, 'checkpoints': checkpoint_time_case}, []),
    'covered-record-form.json': ({
        kind: [{'id': item['id'], 'item': item, 'result':
                'accepted' if item['expected'] == 'covers' else 'refused',
                **({'rule': item['rule']} if 'rule' in item else {})}
               for item in record_form[kind]] for kind in ('operation', 'renewal', 'checkpoints')
    }, {kind: lambda item, kind=kind: record_case(kind, item['item'])
        for kind in ('operation', 'renewal', 'checkpoints')}, []),
    'log-record-older.json': ({
        group: [{**item, 'result': 'refused' if 'rule' in item else 'accepted'}
                for item in record_older[group]] for group in ('older', 'changes')
    }, {'older': record_older_case, 'changes': record_older_case}, []),
    'log-time-coverage.json': ({
        'cases': [{**item, 'result': 'accepted'} if item['expected'] == 'counts' else
                  {**item, 'result': 'refused', 'rule': item['expected']}
                  for item in log_time['cases']],
        'entries': log_time['entries'],
    }, {'cases': lambda item: log_time_case(item) or 'counts',
        'entries': lambda item: {'jws': reader.log_entry, 'record': reader.record_entry}[
            item['kind']](bytes.fromhex(item['hex'])).hex()}, []),
}


def boundary_document(name):
    place = boundaries['documents'][name]
    if 'member' not in place:
        return json.loads((VECTORS / place['vector']).read_text('utf-8'))
    value = load(place['vector'])
    for member in place['member']:
        value = value[member]
    return json.loads(decode(value))


BOUNDARY_READERS = {
    'operation': records.operation_record, 'renewal': records.renewal_record,
    'checkpoint': records.checkpoint_record,
    'logTime': lambda raw: records.checkpoint_record(raw, 'synthetic-log-time-record-v1'),
    'tokenRenewal': records.token_renewal_record, 'outer': reader.outer_record,
    'later': lambda raw: reader.later_record(
        b'CCS2' + len(raw).to_bytes(4, 'big') + raw + bytes(8)),
    'artifact': reader.proof_artifact,
}


def boundary_case(item):
    """Reads the document of the case with the joined parts in the place that the case names."""
    text = ''.join(part if isinstance(part, str) else part[0] * part[1] for part in item['value'])
    if item['at']:
        document = holder = boundary_document(item['document'])
        for name in item['at'][:-1]:
            holder = holder[name]
        holder[item['at'][-1]] = 'the place of the change'
        whole = json.dumps(document, separators=(',', ':'), ensure_ascii=False)
        text = whole.replace('"the place of the change"', text)
    return BOUNDARY_READERS[item['document']](text.encode('utf-8'))


def boundary_verification(item):
    """The artifact with an empty member is read, and then the verification refuses it."""
    try:
        proof = boundary_case(item)
    except Refused as refusal:
        raise Refused(f'not restored: {refusal}') from None
    return reader.log_proof(jws, proof, transition_policies['ed25519-external'],
                            decode(ed25519['previousCheckpointBase64']))


def boundary_policy(item):
    if item['log'] == 'ml-dsa-87':
        before, after = (decode(transition['notes'][name]) for name in ('fiveBoth', 'sevenMlDsa87'))
    else:
        before, after = five['checkpointNote'], seven['checkpointNote']
    policy = dict(transition_policies[item['log']])
    policy.pop(item['member'], None)
    if 'value' in item:
        policy[item['member']] = item['value']
    if item['call'] == 'tiled':
        return reader.log_proof(jws, {**seven, 'checkpointNote': after}, policy, before)
    return reader.older_log_proof(jws, {**five, 'checkpointNote': before},
                                  seven['consistencyPathHex'], policy, after)


GROUPS['record-reader-boundaries.json'] = ({
    group: [{'id': item['id'], 'item': item, **({'result': 'accepted'} if item['expected'] == 'read'
             else {'result': 'refused', 'rule': item['expected']})} for item in boundaries[group]]
    for group in ('records', 'outer', 'artifacts', 'empty', 'policies')
}, {group: lambda item, call=call: call(item['item']) and None for group, call in {
    'records': boundary_case, 'outer': boundary_case, 'artifacts': boundary_case,
    'empty': boundary_verification, 'policies': boundary_policy}.items()}, [])


def form_record_case(item):
    """The changed record, with the texts of the case around it and in its place."""
    value = item['item']
    document = holder = form_document(value['document'])
    for name in value['at'][:-1]:
        holder = holder[name]
    holder[value['at'][-1]] = 'the place of the change'
    whole = json.dumps(document, separators=(',', ':'), ensure_ascii=False)
    text = whole.replace('"the place of the change"', value['value'])
    raw = (value.get('before', '') + text + value.get('after', '')).encode('utf-8')
    found = BOUNDARY_READERS[value['document']](raw)
    usual = BOUNDARY_READERS[value['document']](
        json.dumps(form_document(value['document'])).encode('utf-8'))
    need(found == (usual[:1] if value['expected'] == 'read-without-notes' else usual),
         'content of the record')


def form_document(name):
    need(record_boundaries['documents'][name] == boundaries['documents'][name], 'document')
    return boundary_document(name)


def form_caller_case(item):
    evidence, decided = item['evidence'], record_boundaries['decided']
    if item['caller'] == 'logTime':
        return after_key_end(tokens.micros(decided['time']), decode(decided['noteBase64']),
                             decided['publicKeyRawHex'], {'trustedUntil': decided['trustedUntil']},
                             decided['validationTime'], evidence, record_boundaries)
    link, = evidence['chain']
    return checkpoint_coverage([(record_boundaries['tokens'][link['token']],
                                 decode(record_boundaries['recordsBase64'][evidence['record']]),
                                 record_boundaries['rootsDerBase64'][evidence['root']])])


def form_outer_case(item):
    found = reader.outer_record(item['item']['text'].encode('utf-8'))
    if item['result'] == 'accepted':
        value = json.loads(item['item']['text'])
        need(list(found) == [value[name] and decode(value[name]) for name in reader.OUTER_NAMES[1:]],
             'content of the outer record')


def small_tree_case(item):
    proof = reader.proof_artifact(decode(small_trees['proofArtifactsBase64'][item['proof']]))
    result = reader.older_log_proof(jws, proof, item['consistencyPathHex'],
                                    transition_policies['ml-dsa-87'],
                                    decode(small_trees['notes'][item['accepted']]))
    return result and None


def with_result(items):
    return [{'id': item['id'], 'item': item, **(
        {'result': 'accepted'} if item['expected'] in ('read', 'read-without-notes') else
        {'result': 'refused', 'rule': item['expected']})} for item in items]


GROUPS['record-form-boundaries.json'] = ({
    **{group: with_result(record_boundaries[group]) for group in ('records', 'outer', 'later')},
    'callers': [{**item, 'result': 'refused', 'rule': item['expected']}
                if item['expected'] == 'checkpoint-not-covered' else {**item, 'result': 'accepted'}
                for item in record_boundaries['callers']],
}, {'records': form_record_case, 'callers': form_caller_case, 'outer': form_outer_case,
    'later': lambda item: reader.later_record(decode(item['item']['base64'])) and None}, [])
GROUPS['caller-rule-order.json'] = ({
    **{group: [{**item, 'result': 'accepted'} if item['expected'] == 'counts' else
               {**item, 'result': 'refused', 'rule': ' '.join(filter(None, [item['expected'], item.get('chainRule')]))}
               for item in rule_order[group]] for group in ('firstToken', 'logTime', 'chains', 'keyEnd')},
    **{group: [{**item, 'result': 'accepted'} for item in rule_order[group]]
       for group in ('olderCaller', 'jwsSignature', 'storedEnd')},
    'storedProofs': [{**item, 'result': 'refused', 'rule': stored_case(item['use'])['rule']}
                     if item['expected'] == 'proof-refused' else {**item, 'result': 'accepted'}
                     for item in rule_order['storedProofs']],
    'checkpoints': [{**item, 'result': 'accepted', 'expected': dict.fromkeys(CHECKPOINTS, item['expected'])}
                    for item in rule_order['checkpoints']],
}, {'firstToken': lambda item: first_token_case(item, rule_order),
    'olderCaller': lambda item: renewed_first_token(rsa_root(item), renewal_of(item['renewal'], rule_order)),
    'jwsSignature': lambda item: jws_signature(*renewal_of(item['renewal'], rule_order)),
    'logTime': lambda item: log_time_case(item) or 'counts',
    'storedProofs': lambda item: record_older_case({**stored_case(item['use']), 'sources': item['sources']}),
    'storedEnd': lambda item: stored_end_case(item, rule_order),
    'checkpoints': lambda item: checkpoint_time_case(
        {**item, **dict.fromkeys(CHECKPOINTS, item['evidence'])}, rule_order),
    'chains': rule_order_chain, 'keyEnd': key_end_case}, [])
GROUPS['jws-signature-at-a-validation-time.json'] = (
    {'cases': [{**item, 'result': 'accepted'} for item in jws_time['cases']]}, {'cases': jws_time_case}, [])
GROUPS['jws-verification.json'] = ({'cases': [
    {**item, 'result': 'accepted'} if item['expected'] == 'counts' else
    {**item, 'result': 'refused', 'rule': item['expected']} for item in jws_verified['cases']]}, {'cases': jws_verification_case}, [])

GROUPS['jws-signature-beside-the-rsa-token.json'] = ({
    'cases': [{**item, 'result': 'accepted'} for item in beside_rsa['cases']],
    'combinations': [{**item, 'result': 'accepted', 'expected': {name: item[name] for name in ('count', 'results', 'sha256')}}
                     for item in beside_rsa['combinations']],
}, {'cases': beside_rsa_case, 'combinations': combination_case}, [])

GROUPS['timestamp-token-chain-of-three.json'] = ({
    'cases': [{**item, 'result': 'accepted'} if item['expected'] == 'counts' else
              {**item, 'result': 'refused', 'rule': item['expected']} for item in chain_of_three['cases']],
}, {'cases': lambda item: revoked_chain_case(item, chain_of_three)}, [])

REASONS.update({f'token-chain {rule}': f'chain, {REASONS[rule]}'
                for rule in [*token_chain['rules'], *revoked['rules']] if f'token-chain {rule}' not in REASONS})
KEY_PAIR_RULES = {reason: rule for run in key_end_pairs['runs'] for rule in run['results'] if rule != 'counts'
                  for reason in REASONS[rule].split('|')}
GROUPS['log-key-end-rule-pairs.json'] = ({
    'cases': [{**item, 'result': 'accepted'} for item in key_end_pairs['cases']],
    'runs': [{**item, 'result': 'accepted', 'expected': {name: item[name] for name in ('count', 'results', 'sha256')}}
             for item in key_end_pairs['runs']],
}, {'cases': key_pair_case, 'runs': key_pair_run}, [])
PAIR_RULES = {REASONS[rule]: rule for run in caller_pairs['runs'] for rule in run['results'] if rule != 'counts'}
GROUPS['caller-rule-pairs.json'] = ({
    'cases': [{**item, 'result': 'accepted'} for item in caller_pairs['cases']],
    'runs': [{**item, 'result': 'accepted', 'expected': {name: item[name] for name in ('count', 'results', 'sha256')}}
             for item in caller_pairs['runs']],
}, {'cases': pair_result, 'runs': pair_run}, [])

GROUPS['operation-record-content.json'] = (
    {'cases': [{**item, 'result': 'accepted'} for item in record_content['cases']]},
    {'cases': record_content_case}, [])



def equation_case(item):
    """The three equations and the result for the signature that the parameters give."""
    generator, message = bytes.fromhex(equation['torsionGeneratorHex']), item['message'].encode()
    key = curve.point_of(equation['privateScalar'], item['keyTorsion'], generator)
    signature = curve.signature_of(item, key, message, generator)
    names = ('withoutCofactor', 'withoutCofactorAndReduction', 'withCofactor')
    return {'equations': dict(zip(names, curve.equations(key, message, signature))),
            'valid': reader.operation_signature((reader.COSE_KEY + key).hex(), message.hex(), signature.hex())}


def proof_with(key, current, previous):
    """The proof of log-proof.json under another key, with a new signature of both checkpoint texts."""
    def note(whole, sign):
        text = whole[:whole.rindex(b'\n\n') + 1]
        line = bytes.fromhex(ed25519['keyIdHex']) + sign(text)
        return text + f"\n\u2014 {ed25519['keyName']} ".encode() + base64.b64encode(line) + b'\n'

    proof = reader.proof_artifact(decode(stored['proofArtifactBase64']))
    return reader.log_proof(jws, {**proof, 'checkpointNote': note(proof['checkpointNote'], current)},
                            {**transition_policies['ed25519-external'], 'publicKeyRawHex': key.hex()},
                            note(decode(ed25519['previousCheckpointBase64']), previous)) and None


def equation_checkpoints(item):
    """Both checkpoint texts signed by the public scalar."""
    generator = bytes.fromhex(equation['torsionGeneratorHex'])
    key = curve.point_of(equation['privateScalar'], item['keyTorsion'], generator)
    return proof_with(key, *(lambda text, parameters=item[name]: curve.signature_of(parameters, key, text, generator)
                             for name in ('current', 'previous')))


def identity_key_case(item):
    """R is rScalar times the base point and S is given, so the signature does not depend on the message."""
    key = bytes.fromhex(item['publicKeyHex'])
    signature = curve.encode(curve.times(identity_key['rScalar'], curve.BASE)) + \
        identity_key['s'].to_bytes(32, 'little')
    if item['place'] == 'operation':
        return reader.operation_signature((reader.COSE_KEY + key).hex(), b'any message'.hex(), signature.hex())
    if item['place'] == 'checkpoints':
        return proof_with(key, lambda text: signature, lambda text: signature)
    text = b'.'.join(jws.split(b'.')[:2] + [base64.urlsafe_b64encode(signature).rstrip(b'=')])
    snapshot = json.dumps({**json.loads(SNAPSHOT), 'compactJwsBase64': base64.b64encode(text).decode()}).encode()
    return jws_signature_at({}, jws_verified, snapshot, JWS_KEY[:12] + key)


GROUPS['ed25519-signature-equation.json'] = ({
    'cases': [{**item, 'result': 'accepted', 'expected': {'equations': item['equations'], 'valid': item['expected']}}
              for item in equation['cases']],
    'checkpoints': [{'id': item['id'], **item, **({'result': 'accepted', 'expected': None} if item['expected'] == 'verified'
                     else {'result': 'refused', 'rule': item['expected']})} for item in equation['checkpoints']],
}, {'cases': equation_case, 'checkpoints': equation_checkpoints}, [])
GROUPS['ed25519-identity-key.json'] = ({'cases': [
    {**item, 'result': 'refused', 'rule': item['expected']} for item in identity_key['cases']]},
    {'cases': identity_key_case}, [])
GROUPS['ed25519-public-key-boundary.json'] = ({
    group: [{**item, 'id': item['publicKeyHex'], 'result': 'refused', 'rule': rule} for item in key_boundary[group]]
    for group, rule in (('smallOrderPoints', 'ed25519-small-order'), ('nonCanonicalEncodings', 'ed25519-encoding'),
                        ('notOnCurve', 'ed25519-encoding'))
}, dict.fromkeys(('smallOrderPoints', 'nonCanonicalEncodings', 'notOnCurve'),
                 lambda item: reader.ed25519_key(bytes.fromhex(item['publicKeyHex']))), [])
GROUPS['ed25519-public-key-accepted.json'] = (
    {'keys': with_result(key_accepted['keys'])},
    {'keys': lambda item: reader.ed25519_key(bytes.fromhex(item['item']['publicKeyHex']))}, [])


def admission_case(item):
    """The operation of operation-evidence.json with the key or the signature of the case."""
    if item['group'] == 'rawKey':
        return reader.ed25519_key(bytes.fromhex(item['hex']))
    _, key, signed = RECORD_CONTENTS['operation']
    signature = RECORD_CONTENTS['operation'][0]
    if item['group'] == 'syntheticCoseKey':
        key = item['hex']
    else:
        signature = item['hex']
    return reader.operation_signature(key, signed, signature)


ADMISSION = {  # The result of each input that is not refused, or the rule that refuses it.
    'rawKey': {'shortHex': 'ed25519-key-length', 'exactHex': None, 'longHex': 'ed25519-key-length'},
    'syntheticCoseKey': {'shortHex': 'cose-key-shape', 'exactHex': True, 'longHex': 'cose-key-shape',
                         'nonLowercaseHex': 'lowercase-hex'},
    'syntheticSignature': {'exactHex': True, 'sameWidthInvalidHex': False, 'shortHex': False, 'longHex': False},
}
GROUPS['ed25519-key-admission.json'] = ({'cases': [
    {'id': f'{group} {name}', 'group': group, 'hex': admission[group][name],
     **({'result': 'refused', 'rule': expected} if isinstance(expected, str) else
        {'result': 'accepted', 'expected': expected})}
    for group, names in ADMISSION.items() for name, expected in names.items()]}, {'cases': admission_case}, [])


def size_digits_case(item):
    """The proof of log-proof.json with a size of so many digits in its checkpoint."""
    proof = reader.proof_artifact(decode(stored['proofArtifactBase64']))
    origin, _, rest = proof['checkpointNote'].split(b'\n', 2)
    size = item['digit'].encode() * item['count']
    return reader.log_proof(jws, {**proof, 'checkpointNote': b'\n'.join([origin, size, rest])},
                            transition_policies['ed25519-external'], decode(ed25519['previousCheckpointBase64']))


GROUPS['log-checkpoint-size-digits.json'] = (
    {'cases': [{**item, 'result': 'refused', 'rule': item['error']} for item in size_digits['cases']]},
    {'cases': size_digits_case}, [])
GROUPS['log-older-proof-small-trees.json'] = (
    {'cases': with_result(small_trees['cases'])},
    {'cases': lambda item: small_tree_case(item['item'])}, [])

GROUPS['source-v6-cbor-head-forms.json'] = ({'cases': [
    {**item, 'rule': 'cbor-head byte-string-type'} if item.get('rule') == 'byte-string-type' else item
    for item in with_result(cbor_heads['cases'])]}, {'cases': lambda item: cbor(item['item'])}, [])


def artifact_form_case(item):
    """The stored proof with the change of the case, read and then verified."""
    text = decode(stored['proofArtifactBase64']).decode('utf-8')
    if 'at' in item:
        document = holder = json.loads(text)
        for name in item['at'][:-1]:
            holder = holder[name]
        holder[item['at'][-1]] = 'the place of the change'
        whole = json.dumps(document, separators=(',', ':'), ensure_ascii=False)
        text = whole.replace('"the place of the change"', item['value'])
    raw = (item.get('before', '') + text + item.get('after', '')).encode('utf-8')
    return reader.log_proof(jws, reader.proof_artifact(raw), transition_policies['ed25519-external'],
                            decode(ed25519['previousCheckpointBase64'])) and None


GROUPS['log-proof-artifact-forms.json'] = ({'cases': [
    {'id': item['id'], 'item': item, **(
        {'result': 'accepted'} if item['expected'] == 'verified' else
        {'result': 'refused', 'rule': 'stored artifact-form' if item['expected'] == 'artifact-form'
         else item['expected']})} for item in artifact_forms['cases']]},
    {'cases': lambda item: artifact_form_case(item['item'])}, [])


def expectation(group, item):
    """Returns the rule or error of a refused case, or None for an accepted one."""
    if 'result' in item:
        return item.get('rule', 'no rule') if item['result'] == 'refused' else None
    if 'expected' in item:
        result = item['expected']
        return (result.get('reason') or result['error']) if result['result'] == 'reject' else None
    return item['error'] if group == 'rejected' else None


def same_value(group, item, value):
    if item.get('result') != 'accepted' or 'expected' not in item:
        return True
    value, expected = json.loads(json.dumps(value)), item['expected']
    if group == 'supportLists':
        return sorted(value) == sorted(expected)
    return value == expected


def compare(without=()):
    """Returns the outcome of each case and the differences from the vectors."""
    outcomes, differences = {}, []
    for file, (vector, calls, other) in GROUPS.items():
        if file in without:
            continue
        lists = [name for name, value in vector.items() if isinstance(value, list)]
        if sorted(lists) != sorted([*calls, *other]):
            raise SystemExit(f'{file}: the groups are not those that this file knows')
        for group, call in calls.items():
            for item in vector[group]:
                rule = expectation(group, item)
                try:
                    value, reason = call(item), None
                except Refused as refusal:
                    value, reason = None, str(refusal)
                if reason is None:
                    same = rule is None and same_value(group, item, value)
                else:
                    allowed = TWO_RULES.get((file, item['id'])) or REASONS.get(rule, '')
                    same = rule is not None and reason in allowed.split('|')
                outcomes[file, group, item['id']] = reason or 'accepted'
                if not same:
                    differences.append(f'{file} {group} {item["id"]}: vector {rule or "accepted"}, '
                                       f'reader {reason or "accepted"}')
    return outcomes, differences


# Without each statement: the cases that get another result (accepted or refused), and the
# cases that are still refused but for another reason.
LITERAL = {'placeholders': (8, 9), 'default log': (16, 25), 'fill rules': (3, 0),
           'field names': (11, 16)}


def main():
    global left_out
    outcomes, differences = compare()
    for text in differences:
        print('different:', text)
    for file, count in Counter(file for file, _, _ in outcomes).items():
        print(f'{file}: {count} cases')
    print(f'{len(outcomes)} cases, {len(differences)} differences')
    failed = bool(differences) or len(outcomes) != CASES
    if not stated_times():
        print('different: the times that the vectors state for the RSA token')
        failed = True
    if not rsa_root_periods():
        print('different: the periods that the vector states for the RSA certificates')
        failed = True
    # No statement of LITERAL is about the last vector, and its long cases take time.
    for left_out, expected in LITERAL.items():
        found = Counter('result' if 'accepted' in (outcome, outcomes[case]) else 'reason'
                        for case, outcome in compare(['record-reader-boundaries.json'])[0].items()
                        if outcome != outcomes[case])
        found = (found['result'], found['reason'])
        print(f'without {left_out}: {found[0]} other results, {found[1]} other reasons')
        failed |= found != expected
    left_out = None
    reader.close()
    sys.exit(1 if failed else 0)


if __name__ == '__main__':
    main()
