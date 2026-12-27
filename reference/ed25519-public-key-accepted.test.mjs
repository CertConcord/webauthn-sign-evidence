import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {ed25519PublicKey, ed25519RawPublicKey, ed25519SpkiPublicKey} from './ed25519-public-key.mjs';

const {keys} = JSON.parse(readFileSync(
  new URL('../vectors/ed25519-public-key-accepted.json', import.meta.url), 'utf8'));
const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');

test('the key check accepts each key and keeps its bytes', async context => {
  assert.equal(keys.length, 7);
  for (const {id, publicKeyHex, expected} of keys)
    await context.test(id, () => {
      assert.equal(expected, 'read');
      const raw = Buffer.from(publicKeyHex, 'hex');
      for (const key of [ed25519PublicKey(raw, 'test key'),
        ed25519SpkiPublicKey(Buffer.concat([spkiPrefix, raw]), 'test key')]) {
        assert.equal(key.asymmetricKeyType, 'ed25519');
        assert.equal(ed25519RawPublicKey(key).toString('hex'), publicKeyHex);
      }
    });
});

// The arithmetic of RFC 8032 section 5.1.4 in projective coordinates, apart from the key check.
const p = 2n ** 255n - 19n, L = 2n ** 252n + 27742317777372353535851937790883648493n;
const mod = value => ((value % p) + p) % p;
const power = (base, exponent) => {
  let result = 1n;
  for (let rest = exponent, factor = mod(base); rest > 0n; rest >>= 1n, factor = factor * factor % p)
    if (rest & 1n) result = result * factor % p;
  return result;
};
const d = mod(-121665n * power(121666n, p - 2n));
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
const isIdentity = ([x, y, z]) => x === 0n && y === z;

test('each key has the stated order', () => {
  for (const {id, publicKeyHex, order} of keys) {
    const y = BigInt('0x' + Buffer.from(publicKeyHex, 'hex').reverse().toString('hex')) & (2n ** 255n - 1n);
    assert(y < p, id);
    const square = mod((y * y - 1n) * power(d * y * y + 1n, p - 2n));
    let x = power(square, (p + 3n) / 8n);
    if (x * x % p !== square) x = x * power(2n, (p - 1n) / 4n) % p;
    assert.equal(x * x % p, square, id);
    // The two points with this y have the same order.
    const point = [x, y, 1n];
    assert.equal(isIdentity(times(8n, point)), false, id);
    assert.equal(isIdentity(times(8n * L, point)), true, id);
    assert.equal(isIdentity(times(L, point)), order === 'prime', id);
  }
});
