"""The form of every stated result of the vectors, which compare.py checks before it reads them.

A form takes a case and gives the members that the case must have and those that it can have, each
with the test of its value. Any other member of STATING is a problem. A value that the reader
compares is tested here for its type only, or not at all.
"""

import base64
import hashlib

import tokens

# The members that can state a result.
STATING = frozenset((
    'result rule expected error reason chainRule withinValidity condition results count sha256 '
    'firstToken jwsSignature counts latestTime equations unread '
    'ed25519From3To5 ed25519From5To7 mlDsa87From5To7').split())
# The words of the forms that are no rule names. Each form allows only its own.
WORDS = frozenset((
    'accepted refused accept reject before not-before covers covers-nothing token-chain counts read '
    'read-without-notes verified does-not-count renewal-too-late renewal-outside-its-certificates '
    'renewal-not-post-quantum').split())


# Tests of a value. Each takes the value and the rule names.

def ANY(value, rules):
    return True


def of_type(kind):
    """A value of exactly this JSON type: true is no number."""
    return lambda value, rules: type(value) is kind


TEXT, LIST, BOOL = map(of_type, (str, list, bool))


def filled(value, rules):
    return type(value) is str and value != ''


def positive(value, rules):
    return type(value) is int and value > 0


def one_of(*words):
    return lambda value, rules: value in words


def word(*words, prefix=''):
    """One of the words, or a rule name, which some groups state without their prefix."""
    return lambda value, rules: type(value) is str and (value in words or prefix + value in rules)


NAME = word()


def inner(*words):
    """A word in a member of an object, where token-chain can stand before the rule of the chain."""
    return lambda value, rules: type(value) is str and (
        value in words or value.removeprefix('token-chain ') in rules)


def members(optional={}, /, **tests):
    """An object with exactly these members, and perhaps the optional ones."""
    every = {**optional, **tests}
    return lambda value, rules: (type(value) is dict and tests.keys() <= value.keys() <= every.keys()
                                 and all(every[name](part, rules) for name, part in value.items()))


def decision(reason):
    """accept alone, or reject with a rule under the given name."""
    accept = members(result=one_of('accept'))
    reject = members(result=one_of('reject'), **{reason: NAME})
    return lambda value, rules: accept(value, rules) or reject(value, rules)


def counted(count):
    """The number of each result; the numbers add up to the count."""
    return lambda value, rules: (type(value) is dict and all(
        inner('counts')(name, rules) and positive(number, rules) for name, number in value.items())
        and sum(value.values()) == count)


# Forms

def fixed(**tests):
    """The same members in every case."""
    return lambda item: (tests, {})


def outcome(expected=None, ids=None):
    """result, with rule if refused. An accepted case has expected always, never, or for these ids."""
    def form(item):
        need = {'result': one_of('accepted', 'refused')}
        if item.get('result') == 'refused':
            need['rule'] = NAME
        elif expected and (ids is None or item['id'] in ids):
            need['expected'] = expected(item)
        return need, {}
    return form


def said(*words, prefix=lambda item: '', condition=False, **more):
    """One word in expected. condition is allowed only beside a refused expected, as a non-empty
    text. Of the RSA root form vector compare.py reads it for the roots, to tell whether the form alone refuses."""
    def form(item):
        refused = item.get('expected') not in words
        return ({'expected': word(*words, prefix=prefix(item)), **more},
                {'condition': filled} if condition and refused else {})
    return form


def chained(*words):
    """One word in expected, without a space, and chainRule exactly beside token-chain."""
    test = word(*words, 'token-chain')

    def form(item):
        need = {'expected': lambda value, rules: test(value, rules) and ' ' not in value}
        if item.get('expected') == 'token-chain':
            need['chainRule'] = NAME
        return need, {}
    return form


def or_refused_proof(test):
    """With rule, the proof is refused; without it, expected is another result."""
    def form(item):
        if 'rule' in item:
            return {'rule': NAME, 'expected': one_of('proof-refused')}, {}
        return {'expected': lambda value, rules: value != 'proof-refused' and test(value, rules)}, {}
    return form


def covered(item):
    """covers, or covers-nothing with its rule."""
    need = {'expected': one_of('covers', 'covers-nothing')}
    if item.get('expected') == 'covers-nothing':
        need['rule'] = NAME
    return need, {}


def callers(item):
    """The log time caller states a word, the checkpoint caller both signatures."""
    tests = {'logTime': word('counts'), 'checkpoints': members(previous=BOOL, current=BOOL)}
    caller = item.get('caller')
    return {'expected': tests[caller] if caller in ('logTime', 'checkpoints') else one_of()}, {}


def larger_rejected(item):
    """error alone. One case states an error text that is no rule name; see TWO_RULES in compare.py."""
    if item['id'] != 'small-tree-another-entry-replaced-and-short-path':
        return {'error': NAME}, {}
    return {'error': word('Tile does not reconstruct signed checkpoint root')}, {}


def rsa(item):
    return 'rsa '


SKIP = None  # A list that the reader does not compare, or that holds no stated result.
NONE = fixed()  # A list named accepted, or cases that state nothing.
OUTCOME = outcome()
ERROR = fixed(error=NAME)
RULE, READ, COUNTS = said(), said('read'), said('counts')
RSA, RSA_READ, RSA_COUNTS = (said(*words, prefix=rsa) for words in ((), ('read',), ('counts',)))
RSA_FORM, RSA_FORM_READ = (said(*words, prefix=rsa, condition=True) for words in ((), ('read',)))
CHECKPOINT_PAIR = fixed(expected=members(previous=inner('counts'), current=inner('counts')))
STORED = fixed(expected=members({'newKey': inner('counts')}, oldKey=inner('counts')))
BOTH_KEYS = members(oldKey=inner('counts'), newKey=inner('counts'))
JWS_AND_TOKEN = fixed(expected=members(firstToken=inner('counts'), jwsSignature=inner('counts')))
# Beside the RSA token, compare.py also reads the rules of that token with the prefix rsa.
JWS_AND_RSA_TOKEN = fixed(expected=members(
    jwsSignature=inner('counts'),
    firstToken=lambda value, rules: inner('counts')(value, rules) or word(prefix='rsa ')(value, rules)))
RUNS = lambda item: ({'count': positive, 'results': counted(item.get('count')),
                      'sha256': lambda value, rules: (type(value) is str and len(value) == 64
                                                      and set(value) <= set('0123456789abcdef'))}, {})
TOKEN_TIME = lambda item: members(accuracyMicros=ANY, genTime=ANY)


def a_time(value, rules):
    """A time in whole seconds of UTC."""
    try:
        return tokens.micros(value) is not None
    except ValueError:
        return False


def not_read(item):
    """limit names the limit of this reader exactly if unread is true."""
    need, may = said(unread=BOOL)(item)
    if item.get('unread') is True:
        return {**need, 'limit': filled}, may
    return need, {**may, 'limit': lambda value, rules: False}


NOT_READ = not_read
CHAIN_LISTS = {'chains': COUNTS, 'firstToken': COUNTS, 'checkpoints': CHECKPOINT_PAIR}

FORMS = {
    'input-form-rejections.json': {
        **dict.fromkeys(('checkpointNotes', 'logInputs', 'entries', 'proofArtifacts', 'outerRecords',
                         'laterRecords', 'cbor', 'supportLists', 'tokens'), OUTCOME),
        **dict.fromkeys(('attestationFormats', 'conditionalArgs', 'operations', 'spkiKeys'), SKIP)},
    'accepted-input-limits.json': {
        'checkpoints': outcome(lambda item: members(currentSize=ANY, index=ANY, previousSize=ANY), {
            'tree-of-one-entry', 'tree-of-eight-entries-after-one',
            'tree-of-2-to-the-53-minus-1-entries'}),
        'outerRecords': outcome(lambda item: members(compactJwsHex=ANY)),
        'cbor': outcome(lambda item: LIST if item.get('call') == 'response' else TEXT),
        'supportLists': outcome(lambda item: LIST),
        'tokens': outcome(TOKEN_TIME),
        **dict.fromkeys(('proofArtifacts', 'conditionalArgs'), OUTCOME),
        **dict.fromkeys(('attestationGate', 'operations', 'derLengths'), SKIP)},
    'log-ml-dsa-87-checkpoint-rejections.json': {'cases': fixed(expected=decision('reason'))},
    'log-signature-transition.json': {'cases': fixed(**dict.fromkeys(
        ('ed25519From3To5', 'ed25519From5To7', 'mlDsa87From5To7'), decision('error')))},
    'log-equal-size-checkpoint.json': {'cases': fixed(expected=decision('error'))},
    'log-larger-tree.json': {'accepted': NONE, 'rejected': larger_rejected, 'largeSiblingLabels': SKIP},
    'log-older-proof.json': {'accepted': NONE, 'rejected': ERROR},
    'log-key-change.json': {'cases': fixed(expected=members(
        **dict.fromkeys(('change', 'newKey', 'oldKey'), decision('error'))))},
    'timestamp-token-fields.json': {'tokens': outcome(TOKEN_TIME)},
    'timestamp-token-not-read.json': {'cases': NOT_READ, 'algorithms': NOT_READ},
    'support-list-length.json': {'supportLists': OUTCOME},
    'timestamp-token-form.json': {'read': fixed(latestTime=a_time), 'refused': ERROR, 'refusedAnchors': ERROR},
    'timestamp-accuracy.json': {'cases': fixed(result=one_of('before', 'not-before')), 'refused': ERROR},
    'timestamp-coverage.json': {},
    'first-token-renewal.json': {'cases': fixed(
        firstToken=word('counts', 'renewal-too-late', 'renewal-not-post-quantum'),
        jwsSignature=word('does-not-count')), 'syntheticGenTimes': SKIP},
    'log-checkpoint-coverage.json': {'cases': fixed(counts=members(previous=BOOL, current=BOOL))},
    'rsa-timestamp-response.json': {'cases': RSA_COUNTS, 'forms': RSA},
    'timestamp-certificate-validity.json': {'cases': COUNTS, 'otherTokens': fixed(withinValidity=BOOL)},
    'timestamp-token-chain.json': {'cases': COUNTS},
    'log-time-after-key-end.json': {'cases': chained('counts'), 'stored': STORED},
    'timestamp-certificate-revoked.json': CHAIN_LISTS,
    'timestamp-signer-certificate.json': {'cases': READ, 'chains': COUNTS},
    'timestamp-certificate-purpose.json': {'forms': READ, 'cases': READ, 'chains': COUNTS, 'rsa': RSA},
    'timestamp-certificate-form.json': {'roots': READ, 'cases': READ},
    'rsa-timestamp-root-form.json': {'roots': RSA_FORM_READ, 'pairs': RSA_FORM_READ, 'responses': RSA_FORM},
    'rsa-timestamp-key-exponent.json': {
        'superseded': SKIP, **dict.fromkeys(('roots', 'signers', 'responses'), RSA_FORM_READ)},
    'timestamp-certificate-critical-extension.json': {
        'superseded': SKIP, 'cases': READ, 'chains': COUNTS, 'forms': READ, 'rsaRoots': RSA_READ,
        'rsaResponses': RSA},
    'timestamp-certificate-key-usage.json': {
        'superseded': SKIP, 'forms': READ, 'cases': READ, 'chains': COUNTS, 'rsa': RSA},
    'timestamp-token-versions.json': {
        'superseded': SKIP, 'cases': READ, 'changed': RULE, 'chains': COUNTS, 'firstLinks': COUNTS,
        'rsa': RSA, 'rsaTstInfos': RSA_READ},
    'rsa-timestamp-certificate-validity.json': {
        'cases': COUNTS, 'withoutValidationTime': said('counts', 'renewal-too-late'),
        'periods': fixed(expected=BOOL)},
    'timestamp-certificate-no-revocation-extension.json': {
        'cases': said('read', prefix=lambda item: 'rsa ' if 'rsaRoot' in item else '')},
    'timestamp-token-values.json': {
        'cases': READ, 'changed': RULE, 'chains': COUNTS, 'rsaTstInfos': RSA_READ, 'rsa': RSA_COUNTS,
        'rsaCertificates': RSA_READ},
    'timestamp-key-usage-encoding.json': {
        'superseded': SKIP, 'forms': READ, 'cases': READ, 'chains': COUNTS, 'roots': READ,
        'rsaRoots': RSA_READ, 'rsa': RSA},
    'timestamp-signed-attributes.json': {'superseded': SKIP, 'cases': READ, 'rsa': RSA_READ},
    'classical-evidence-at-a-validation-time.json': {'firstToken': COUNTS, 'checkpoints': CHECKPOINT_PAIR},
    'covered-record-form.json': dict.fromkeys(('operation', 'renewal', 'checkpoints'), covered),
    'log-record-older.json': {'older': or_refused_proof(word('counts')),
                              'changes': or_refused_proof(BOTH_KEYS)},
    'log-time-coverage.json': {'cases': COUNTS, 'entries': outcome(lambda item: TEXT)},
    'record-reader-boundaries.json': {
        **dict.fromkeys(('records', 'outer', 'policies'), READ), 'artifacts': RULE, 'empty': RULE},
    'record-form-boundaries.json': {
        'records': said('read', 'read-without-notes'), 'callers': callers, 'outer': READ, 'later': READ},
    'caller-rule-order.json': {
        'firstToken': RULE, 'olderCaller': said('renewal-outside-its-certificates', 'renewal-too-late'),
        'jwsSignature': said('counts', 'does-not-count'), 'logTime': COUNTS, 'storedProofs': RULE,
        'storedEnd': STORED, 'checkpoints': RULE, 'chains': RULE, 'keyEnd': chained('counts')},
    'jws-signature-at-a-validation-time.json': {'cases': JWS_AND_TOKEN},
    'jws-verification.json': {'cases': COUNTS},
    'jws-signature-beside-the-rsa-token.json': {'cases': JWS_AND_RSA_TOKEN, 'combinations': RUNS},
    'timestamp-token-chain-of-three.json': {'cases': COUNTS},
    'timestamp-revocation-keys.json': {**CHAIN_LISTS, 'keyEnd': COUNTS},
    'log-key-end-rule-pairs.json': {'cases': chained('counts'), 'runs': RUNS},
    'stored-proof-revocations.json': {'stored': STORED, 'storedEnd': STORED},
    'revocation-fact-forms.json': {'cases': COUNTS},
    'validation-time-forms.json': {'cases': COUNTS, 'facts': COUNTS},
    'caller-rule-pairs.json': {'cases': COUNTS, 'runs': RUNS},
    'operation-record-content.json': {'cases': fixed(expected=members(
        atTheValidationTime=inner('counts'), withoutAValidationTime=BOOL))},
    'ed25519-signature-equation.json': {
        'cases': fixed(expected=BOOL, equations=members(
            withoutCofactor=BOOL, withoutCofactorAndReduction=BOOL, withCofactor=BOOL)),
        'checkpoints': said('verified')},
    'ed25519-identity-key.json': {'cases': RULE},
    # The cases have no id and state no result: compare.py takes the rule from the name of the list,
    # and reason is an explanation.
    'ed25519-public-key-boundary.json': dict.fromkeys(
        ('smallOrderPoints', 'nonCanonicalEncodings', 'notOnCurve'), SKIP),
    'ed25519-public-key-accepted.json': {'keys': READ},
    'ed25519-key-admission.json': {},
    # count is an input here: the number of digits of the size.
    'log-checkpoint-size-digits.json': {'cases': fixed(error=NAME, count=positive)},
    'log-older-proof-small-trees.json': {'cases': READ},
    'source-v6-cbor-head-forms.json': {'cases': READ},
    'log-proof-artifact-forms.json': {'cases': said('verified')},
}

# The tokens that state no time, and those that state no accuracy, by vector and by the first two names
# on the way to them. Every other token states both.
NO_TIME = {
    'timestamp-token-not-read.json': ('tokens',), 'timestamp-token-values.json': ('tokens',),
    'classical-evidence-at-a-validation-time.json': ('tokens rsaSecondToken',),
    'timestamp-token-chain.json': ('tokens rsa',)}
TST_INFO = bytes.fromhex('060b2a864886f70d0109100104')
NO_ACCURACY = {'timestamp-signed-attributes.json': ('cases',)}


def tokens_of(value, path=()):
    """Each object with the bytes of a token, or with the changes that make them from another token."""
    if isinstance(value, dict):
        if 'tokenDerBase64' in value or {'of', 'tokenDerSha256'} <= value.keys() or \
                'of' in value and len(path) == 2 and path[0] == 'tokens':
            yield ' '.join((*path, '-')[:2]), value
        for name, part in value.items():
            yield from tokens_of(part, (*path, name))
    elif isinstance(value, list):
        for place, part in enumerate(value):
            name = part.get('id', f'#{place}') if isinstance(part, dict) else f'#{place}'
            yield from tokens_of(part, (*path, str(name)))


def accuracy_der(token):
    """The accuracy that a token states, in DER: whole seconds, or the bytes themselves. None: not one accuracy."""
    stated = {name: type(value) for name, value in token.items() if name.startswith('accuracy')}
    if stated == {'accuracySeconds': int} and 0 <= token['accuracySeconds'] < 128:
        return bytes([0x30, 3, 2, 1, token['accuracySeconds']])
    if stated == {'accuracyDerHex': str}:
        try:
            return bytes.fromhex(token['accuracyDerHex'])
        except ValueError:
            return None
    return None


def with_changes(raw, changes):
    """The bytes with each change; the offsets are those of the original bytes."""
    for change in reversed(changes):
        start, end = change['at'], change['at'] + change['remove']
        raw = raw[:start] + bytes.fromhex(change['insertHex']) + raw[end:]
    return raw


def bytes_of(token, tokens):
    """The bytes of a token. For changes to another token of the vector, they are made from the bytes of that one."""
    if 'of' in token:
        return with_changes(bytes_of(tokens[token['of']], tokens), token['changes'])
    return base64.b64decode(token['tokenDerBase64'])


def time_and_accuracy(raw):
    """The content of genTime in the bytes of a token and the accuracy in DER, empty without one, read from
    the TSTInfo by its place. An ordering that follows the accuracy belongs to it here."""
    def after(at):
        """The start of the content of the element at this place, and its end."""
        size, start = raw[at + 1], at + 2
        if size > 128:
            start += size - 128
            size = int.from_bytes(raw[at + 2:start], 'big')
        return start, start + size
    at = raw.index(TST_INFO) + len(TST_INFO)
    for _ in range(3):  # The tag [0], the octet string and the sequence.
        at = after(at)[0]
    while raw[at] != 0x18:
        at = after(at)[1]
    start, end = after(at)
    last = after(end)[1] if raw[end] == 0x30 else end
    if last > end and raw[last:last + 2] == b'\x01\x01':
        last += 3
    return raw[start:end], raw[end:last]


def of_tokens(file, vector):
    """A token states the genTime and the accuracy that its bytes have."""
    for place, token in tokens_of(vector):
        def listed(table):
            return any(f'{place} '.startswith(f'{name} ') for name in table.get(file, ()))
        try:
            raw = bytes_of(token, vector.get('tokens'))
        except (KeyError, TypeError, ValueError):
            yield f'{place}: the token has no bytes and no changes to another token that give them'
            continue
        if 'of' in token and hashlib.sha256(raw).hexdigest() != token.get('tokenDerSha256'):
            yield f'{place}: the changes do not give the token with this SHA-256'
        if listed(NO_TIME):
            continue
        time, accuracy = token.get('genTime'), b'' if listed(NO_ACCURACY) else accuracy_der(token)
        if not isinstance(time, str) or accuracy is None:
            yield f'{place}: the token does not state one time and one accuracy'
            continue
        try:
            held = time_and_accuracy(raw)
        except (IndexError, ValueError):
            held = None, None
        if held[0] != time.encode('latin-1', 'replace') or not listed(NO_ACCURACY) and held[1] != accuracy:
            yield f'{place}: the bytes of the token have another time or accuracy'


def of_case(form, item, rules):
    """A case has each member that its form asks for, with a value of its form, and no other statement."""
    need, may = form(item)
    tests = {**may, **need}
    for name in need:
        if name not in item:
            yield f'{name} is missing'
    for name, value in item.items():
        if name in tests:
            if not tests[name](value, rules):
                yield f'{name} has a wrong value'
        elif name in STATING:
            yield f'{name} is not used here'


def is_name(value):
    """A text in one line that is not blank."""
    return isinstance(value, str) and value.isprintable() and value.strip() != ''


def of_names(cases):
    """Each case is an object with a text id of its own, in one line and not blank; otherwise its position names it."""
    seen = set()
    for place, item in enumerate(cases):
        if not isinstance(item, dict):
            yield f'#{place}: the case is no object'
        elif not is_name(item.get('id')):
            yield f'#{place}: the case has no text id'
        elif item['id'] in seen:
            yield f'#{place}: the id is there twice'
        else:
            seen.add(item['id'])


def of_list(form, cases, rules):
    """The names of the cases, and then their statements."""
    names = list(of_names(cases))
    yield from names
    if not names:
        for item in cases:
            yield from (f'{item["id"]}: {text}' for text in of_case(form, item, rules))


def names(file, vector):
    """What is wrong in the names of the cases, which compare.py uses before it can check their statements."""
    return [f'{file} {name} {text}' for name, form in FORMS[file].items()
            if form and isinstance(vector, dict) and isinstance(vector.get(name), list)
            for text in of_names(vector[name])]


def problems(file, vector, rules):
    """What is wrong in the statements of a vector. A list and the table must name each other."""
    if not isinstance(vector, dict):
        return [f'{file} - -: the vector is no object']
    table = FORMS[file]
    found = [f'{file} {name} -: a list that FORMS does not name'
             for name, value in vector.items() if isinstance(value, list) and name not in table]
    for name, form in table.items():
        if not isinstance(vector.get(name), list):
            found.append(f'{file} {name} -: the list is missing')
        elif not vector[name]:
            found.append(f'{file} {name} -: the list is empty')
        elif form:
            found += [f'{file} {name} {text}' for text in of_list(form, vector[name], rules)]
    found += [f'{file} {text}' for text in of_tokens(file, vector)]
    return found
