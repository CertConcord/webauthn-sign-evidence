// Computes the Ed25519 inputs of vectors/ed25519-signature-equation.json from their parameters, for
// the build tool and the tests. The private scalar is the public number 1, so anyone can compute
// these bytes, and they stand for no signer. They stay in memory: the vector holds only parameters.
import {createHash} from 'node:crypto';

const p = 2n ** 255n - 19n;
const L = 2n ** 252n + 27742317777372353535851937790883648493n;
const mod = value => ((value % p) + p) % p;
const power = (base, exponent) => {
  let result = 1n;
  for (let rest = exponent, factor = mod(base); rest > 0n; rest >>= 1n, factor = factor * factor % p)
    if (rest & 1n) result = result * factor % p;
  return result;
};
const invert = value => power(value, p - 2n);
const d = mod(-121665n * invert(121666n));
const number = raw => BigInt('0x' + Buffer.from(raw).reverse().toString('hex'));
const octets = value => Buffer.from(value.toString(16).padStart(64, '0'), 'hex').reverse();

// Points are [X, Y, Z] with x = X / Z and y = Y / Z.
const add = ([x1, y1, z1], [x2, y2, z2]) => {
  const a = z1 * z2 % p, b = a * a % p, c = x1 * x2 % p, e = y1 * y2 % p, f = d * c % p * e % p;
  return [a * mod(b - f) % p * mod((x1 + y1) * (x2 + y2) - c - e) % p,
    a * (b + f) % p * (e + c) % p, mod(b - f) * (b + f) % p];
};
const times = (count, point) => {
  let sum = [0n, 1n, 1n];
  for (let rest = count, next = point; rest > 0n; rest >>= 1n, next = add(next, next))
    if (rest & 1n) sum = add(sum, next);
  return sum;
};
const equal = ([x1, y1, z1], [x2, y2, z2]) =>
  mod(x1 * z2 - x2 * z1) === 0n && mod(y1 * z2 - y2 * z1) === 0n;
function encode([x, y, z]) {
  const inverse = invert(z);
  return octets(y * inverse % p | (x * inverse % p & 1n) << 255n);
}
// RFC 8032 section 5.1.3, or null.
function decode(raw) {
  const value = number(raw), sign = value >> 255n, y = value & (1n << 255n) - 1n;
  if (y >= p) return null;
  const square = mod((y * y - 1n) * invert(d * y * y + 1n));
  let x = power(square, (p + 3n) / 8n);
  if (x * x % p !== square) x = x * power(2n, (p - 1n) / 4n) % p;
  if (x * x % p !== square || (x === 0n && sign === 1n)) return null;
  return [(x & 1n) === sign ? x : p - x, y, 1n];
}

const base = decode(octets(4n * invert(5n) % p));
// A point of order 8. The multiples 0 to 7 of it are the eight points of small order.
export const torsionGeneratorHex = '26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05';
const torsion = Array.from({length: 8}, (_, count) =>
  times(BigInt(count), decode(Buffer.from(torsionGeneratorHex, 'hex'))));

const pointOf = (scalar, count) => encode(add(times(BigInt(scalar), base), torsion[count]));
const challenge = (r, key, message) =>
  number(createHash('sha512').update(r).update(key).update(message).digest());

// The public key is B plus a multiple of the torsion generator.
export const publicKeyOf = keyTorsion => pointOf(1, keyTorsion);

// R from its scalar and its multiple of the torsion generator, or from its encoding, and S = r + k.
export function signatureOf({keyTorsion, rScalar, rTorsion, rEncodingHex, change}, message) {
  const r = rEncodingHex === undefined ? pointOf(rScalar, rTorsion) : Buffer.from(rEncodingHex, 'hex');
  const signed = change === 'another-message' ? Buffer.concat([message, Buffer.from('.')]) : message;
  const s = (BigInt(rScalar) + challenge(r, publicKeyOf(keyTorsion), signed)) % L;
  return Buffer.concat([r, octets(s + ({'s-plus-one': 1n, 's-plus-l': L}[change] ?? 0n))]);
}

// The equation of RFC 8032 section 5.1.7 in three forms. R or S that cannot be decoded meets none.
export function equationsOf(message, key, signature) {
  const r = decode(signature.subarray(0, 32)), a = decode(key), s = number(signature.subarray(32));
  const k = challenge(signature.subarray(0, 32), key, message);
  const holds = (factor, scalar) => r !== null && s < L &&
    equal(times(factor * s, base), add(times(factor, r), times(factor, times(scalar, a))));
  return {withoutCofactor: holds(1n, k % L), withoutCofactorAndReduction: holds(1n, k),
    withCofactor: holds(8n, k)};
}
