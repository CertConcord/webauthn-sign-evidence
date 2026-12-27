"""The key rule and the signature rule for Ed25519 in draft.md, computed from RFC 8032.

It verifies signatures without Node.js. Its arithmetic takes no constant time, and it holds no key
but the public scalar of ed25519-signature-equation.json.
"""
import hashlib
from functools import lru_cache

P = 2 ** 255 - 19
L = 2 ** 252 + 27742317777372353535851937790883648493
D = -121665 * pow(121666, -1, P) % P
ROOT = pow(2, (P - 1) // 4, P)  # A square root of -1.
IDENTITY = (0, 1, 1, 0)  # X, Y, Z and T with x = X / Z, y = Y / Z and x * y = T / Z.


def add(one, two):
    a = (one[1] - one[0]) * (two[1] - two[0]) % P
    b = (one[1] + one[0]) * (two[1] + two[0]) % P
    c = 2 * one[3] * two[3] * D % P
    d = 2 * one[2] * two[2] % P
    e, f, g, h = b - a, d - c, d + c, b + a
    return e * f % P, g * h % P, f * g % P, e * h % P


def times(count, point):
    result = IDENTITY
    while count:
        if count & 1:
            result = add(result, point)
        point, count = add(point, point), count >> 1
    return result


def equal(one, two):
    return ((one[0] * two[2] - two[0] * one[2]) % P == 0 and
            (one[1] * two[2] - two[1] * one[2]) % P == 0)


def decode(raw):
    """Section 5.1.3: the point, or None for an encoding that is not canonical or not on the curve."""
    value = int.from_bytes(raw, 'little')
    sign, y = value >> 255, value & (1 << 255) - 1
    if len(raw) != 32 or y >= P:
        return None
    u, v = (y * y - 1) % P, (D * y * y + 1) % P
    x = u * pow(v, 3, P) * pow(u * pow(v, 7, P), (P - 5) // 8, P) % P
    if v * x * x % P == -u % P:
        x = x * ROOT % P
    if v * x * x % P != u or (x == 0 and sign):
        return None
    if x & 1 != sign:
        x = P - x
    return x, y, 1, x * y % P


def encode(point):
    inverse = pow(point[2], -1, P)
    x, y = point[0] * inverse % P, point[1] * inverse % P
    return (y | (x & 1) << 255).to_bytes(32, 'little')


BASE = decode((4 * pow(5, -1, P) % P).to_bytes(32, 'little'))


def small_order(point):
    return equal(times(8, point), IDENTITY)


@lru_cache(maxsize=None)
def key_refusal(raw):
    """The reason to refuse a public key of 32 bytes, or None."""
    point = decode(raw)
    if point is None:
        return 'key encoding'
    return 'key of small order' if small_order(point) else None


def challenge(key, message, signature):
    return int.from_bytes(hashlib.sha512(signature[:32] + key + message).digest(), 'little')


def equations(key, message, signature):
    """Section 5.1.7 without the cofactor, the same with k not reduced modulo L, and with the cofactor."""
    a, r, s = decode(key), decode(signature[:32]), int.from_bytes(signature[32:], 'little')
    if a is None or r is None or s >= L:
        return False, False, False
    k = challenge(key, message, signature)

    def holds(factor, scalar):
        return equal(times(factor * s, BASE), add(times(factor, r), times(factor * scalar, a)))

    return holds(1, k % L), holds(1, k), holds(8, k)


@lru_cache(maxsize=None)
def valid(key, message, signature):
    """The rule of the draft for a signature of 64 bytes."""
    r = decode(signature[:32])
    return r is not None and not small_order(r) and equations(key, message, signature)[0]


# The inputs of ed25519-signature-equation.json, whose private scalar is the public number 1

def point_of(scalar, torsion, generator):
    return encode(add(times(scalar, BASE), times(torsion, decode(generator))))


def signature_of(item, key, message, generator):
    """R from its scalar and its multiple of the torsion generator, or from its encoding, and S = r + k."""
    r = (bytes.fromhex(item['rEncodingHex']) if 'rEncodingHex' in item else
         point_of(item['rScalar'], item['rTorsion'], generator))
    change = item.get('change')
    signed = message + b'.' if change == 'another-message' else message
    s = (item['rScalar'] + challenge(key, signed, r)) % L
    return r + (s + {None: 0, 'another-message': 0, 's-plus-one': 1, 's-plus-l': L}[change]).to_bytes(32, 'little')
