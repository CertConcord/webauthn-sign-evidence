"""Compares the second reader with the vectors: python3 tools/second-reader/compare.py

The section "Use of the vectors by another implementation" in draft.md gives every input that
a vector does not hold itself, and this file takes them as that section gives them. A case that
has another result, or is refused for another reason, is a difference and ends with exit code 1.

The second part leaves out one statement of the draft at a time and reads the vectors without
it. The number of cases that then differ is fixed in LITERAL.
"""
import base64
import json
import re
import sys
from collections import Counter
from pathlib import Path

sys.dont_write_bytecode = True  # A run leaves no files in the checkout.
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
key_change = load('log-key-change.json')
token_fields = load('timestamp-token-fields.json')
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
key_end = load('log-time-after-key-end.json')
timed = load('classical-evidence-at-a-validation-time.json')
revoked = load('timestamp-certificate-revoked.json')
rsa = load('rsa-timestamp-response.json')
signer_certificate = load('timestamp-signer-certificate.json')
purpose = load('timestamp-certificate-purpose.json')
certificate_form = load('timestamp-certificate-form.json')
rsa_root_form = load('rsa-timestamp-root-form.json')
critical = load('timestamp-certificate-critical-extension.json')
signed_attributes = load('timestamp-signed-attributes.json')
boundaries = load('record-reader-boundaries.json')
key_usage = load('timestamp-certificate-key-usage.json')
token_versions = load('timestamp-token-versions.json')
usage_encoding = load('timestamp-key-usage-encoding.json')


def present(vector, file, group):
    """The cases with the present result, where the vector states that of an earlier rule."""
    other = {item['id']: item for item in critical['superseded'] + signed_attributes['superseded']
             + key_usage['superseded'] + token_versions['superseded']
             + usage_encoding['superseded']
             if (item['vector'], item['group']) == (file, group)}
    listed = {item['id']: item['expected'] for item in vector[group] if item['id'] in other}
    if listed != {name: item['stated'] for name, item in other.items()}:
        raise SystemExit(f'{file}: a superseded result is not in the vector')
    return [{**item, 'expected': other.get(item['id'], item)['expected']}
            for item in vector[group]]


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
CASES = 2338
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


def token_chain_case(item, vector=token_chain, deadline='classicalDeadline'):
    # The first token covers the operation, whatever record its link names.
    links = [(decode(vector['tokens'][link['token']]['tokenDerBase64']),
              decode(vector['recordsBase64'][link['record']])
              if place > 0 and link['record'] != 'operation' else operation)
             for place, link in enumerate(item['chain'])]
    chain_of_tokens(links, vector, item, vector[deadline], item['validationTime'])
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
    timed_chain(evidence, None, vector['operationDeadline'], item['validationTime'], vector, facts)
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
        except Refused:
            raise Refused('token of the chain') from None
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


def timed_chain(evidence, source, deadline, validation_time, vector=timed, facts=()):
    """The chain of a case whose first token covers a record of another vector, or the operation."""
    first, *later = evidence['chain']
    covered = operation if source is None else covered_bytes(source, evidence['record'])
    links = [(decode(vector['tokens'][first['token']]['tokenDerBase64']), covered),
             *((decode(vector['tokens'][link['token']]['tokenDerBase64']),
                decode(vector['recordsBase64'][link['record']])) for link in later)]
    return chain_of_tokens(links, vector, evidence, deadline, validation_time, facts)


def first_token():
    """The RSA token in the outer snapshot, read with the request beside it."""
    covered, request, response, _ = reader.outer_record(SNAPSHOT)
    return responses.response(response, request, covered, RSA_ROOT)


def stated_times():
    """Whether the vectors state the times that this reader finds in the RSA token."""
    first, period = first_token(), timed['firstTokenPeriod']
    found = [first['genTimeMicros'], *first['ends'], first['latest']]
    return found == [*map(tokens.micros, (period['genTime'], period['signerNotAfter'],
                                          period['rootNotAfter'], revoked['firstTokenLatest']))]


def renewal_contents(raw):
    """The snapshot, the RSA root and perhaps the JWS key in covered bytes, or nothing."""
    if raw == SNAPSHOT:
        return [raw, None]
    try:
        return records.renewal_record(raw)
    except Refused:
        return [None, None]


def first_token_case(item, vector=timed):
    """The RSA token at a validation time."""
    first, now = first_token(), tokens.micros(item['validationTime'])
    deadline = tokens.micros(item.get('deadline', timed['timestampDeadline']))
    facts = revocation_facts(item, item['validationTime'])
    need(now >= first['genTimeMicros'], 'validation before the RSA token')
    limits = revoked_limits(facts, first['certificate'], first['key'], first['latest'])
    if 'evidence' not in item:
        need(not limits and now < deadline and all(now <= end for end in first['ends']),
             'RSA token without a renewal')
        return 'counts'
    held = renewal_contents(covered_bytes(renewal, item['evidence']['record']))
    need(held[0] == SNAPSHOT, 'snapshot in the record')
    need(held[1] == RSA_ROOT, 'RSA root in the record')
    latest = timed_chain(item['evidence'], renewal, min(deadline, *first['ends'], *limits),
                         item['validationTime'], vector, facts)
    need(latest >= first['genTimeMicros'], 'renewal before the RSA token')
    return 'counts'


def renewal_case(item):
    """The older caller without a validation time, which always requires a renewal."""
    first, name = first_token(), item['renewal']
    without = {'jwsSignature': 'does-not-count'}
    if name is None:
        return {'firstToken': 'no-renewal', **without}
    if name == 'later-timestamp.json':
        source = load(name)
        responses.response(decode(source['laterResponseDerBase64']),
                           decode(source['laterRequestDerBase64']), SNAPSHOT, RSA_ROOT)
        return {'firstToken': 'renewal-not-post-quantum', **without}
    stated = renewal['tokens'][name]
    raw = covered_bytes(renewal, stated['covered'])
    token = tokens.token(decode(stated['tokenDerBase64']), raw, decode(renewal['trustAnchorDerBase64']))
    latest, within = tokens.latest_time(token), tokens.within_validity(token)
    snapshot, root, *key = renewal_contents(raw)
    result = 'counts'
    if latest >= min(tokens.micros(renewal['timestampDeadline']), *first['ends']):
        result = 'renewal-too-late'
    elif not within:
        result = 'renewal-outside-its-certificates'
    elif snapshot != SNAPSHOT:
        result = 'snapshot-not-covered'
    elif root != RSA_ROOT:
        result = 'root-not-covered'
    signature = (latest < tokens.micros(renewal['jwsDeadline']) and within and
                 snapshot == SNAPSHOT and
                 key == [bytes.fromhex(load('optional-jws.json')['publicKeySpkiDerHex'])])
    return {'firstToken': result, 'jwsSignature': 'counts' if signature else 'does-not-count'}


def checkpoint_coverage_case(item):
    """Whether one of the tokens covers each Ed25519 checkpoint signature in time."""
    counts = dict.fromkeys(CHECKPOINTS, False)
    for name in item['tokens']:
        stated = log_coverage['tokens'][name]
        raw = covered_bytes(log_coverage, stated['covered'])
        token = tokens.token(decode(stated['tokenDerBase64']), raw,
                             decode(log_coverage['trustAnchorDerBase64']))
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


def checkpoint_time_case(item, vector=timed):
    """Each of the two Ed25519 checkpoint signatures with its own chain."""
    facts = revocation_facts(item, item['validationTime'])
    results = {}
    for name, note in CHECKPOINTS.items():
        try:
            need(name in item, 'no chain for a checkpoint')
            raw = covered_bytes(log_coverage, item[name]['record'])
            try:
                key, *held = records.checkpoint_record(raw)
            except Refused:
                raise Refused('checkpoint record') from None
            need(key == ed25519['publicKeyRawHex'], 'log key in the record')
            need(note in held, 'checkpoint in the record')
            timed_chain(item[name], log_coverage, timed['checkpointDeadline'], item['validationTime'],
                        vector, facts)
            results[name] = 'counts'
        except Refused as refusal:
            results[name] = next(rule for rule in [*timed['rules'], *token_chain['rules'], *revoked['rules']]
                                 if REASONS.get(rule) == str(refusal))
    return results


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
        signature, key, content = records.operation_record(covered_bytes(log_time, name))
    except Refused:
        raise Refused('covered content') from None
    return bytes.fromhex(signature), key, content


def log_time_case(item):
    log_time_decision(item, log_time['verificationTime'])


def log_time_decision(item, verification_time):
    """The six conditions; returns the time and the note of the checkpoint that decides."""
    source, name = item['timeSource'], item['proof']
    if name == 'log-proof.json':
        covered, policy, scheme = 'jws', ed25519, 'ed25519-external'
    else:
        stated, scheme = log_time['proofs'][name], 'ml-dsa-87'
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
    logged = jws if covered == 'jws' else covered_bytes(log_time, covered)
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
                         now, item.get('evidence'))


def after_key_end(time, note, log_key, source, now, evidence):
    """The rules on the end of trust in the key that signed the time."""
    if 'trustedUntil' not in source:
        return 'counts'
    need(now is not None, 'no validation time')
    if tokens.micros(now) <= tokens.micros(source['trustedUntil']):
        return 'counts'
    need(evidence is not None, 'no token after the end of the log key')

    def covered(name):
        return operation if name == 'operation' else decode(key_end['recordsBase64'][name])
    first, *later = evidence['chain']
    try:
        key, *notes = records.checkpoint_record(covered(evidence['record']),
                                                'synthetic-log-time-record-v1')
    except Refused:
        raise Refused('log time record') from None
    need(key == log_key, 'log key in the record')
    need(note in notes, 'checkpoint in the record')
    links = [(decode(key_end['tokens'][link['token']]['tokenDerBase64']), covered(name))
             for link, name in [(first, evidence['record']),
                                *((link, link['record']) for link in later)]]
    try:
        latest = chain_of_tokens(links, key_end, evidence, source['trustedUntil'], now)
    except Refused as refusal:
        raise Refused(f'chain, {refusal}') from None
    need(time <= latest, 'checkpoint later than its token')
    return 'counts'


def stored_end_case(item):
    """The same rules for a stored proof and for each key of a key change."""
    used = next(case for group in ('older', 'changes') for case in record_older[group]
                if case['id'] == item['use'])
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
                          source, now, item.get('evidence'))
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
    responses.tst_info(bytes.fromhex(item['tstInfoHex']),
                       decode(rsa['coveredBase64'][stored['covered']]))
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
    # record-reader-boundaries.json
    'record-depth': 'depth of a document', 'outer-names': 'record names',
    'artifact-depth': 'depth of a document', 'artifact-index': 'artifact index',
    'artifact-format': 'artifact format', 'artifact-base64': 'base64',
    'artifact-path': 'path node', 'checkpoint-size': 'note size', 'entry-count': 'entry count',
    'tile-width': 'tile length', 'log-scheme': 'log scheme', 'log-key-id': 'key ID',
    'log-key': 'key',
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
    'no-coverage': 'no chain for a checkpoint', 'checkpoint-record': 'checkpoint record',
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
