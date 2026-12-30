import {createPublicKey, verify} from 'node:crypto';
import {types} from 'node:util';
import {byteView} from './native-bytes.mjs';

const p = 2n ** 255n - 19n;
const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex');
const byteViewPrototype = Object.getPrototypeOf(Uint8Array.prototype);
const nativeByteLength = Object.getOwnPropertyDescriptor(
  byteViewPrototype, 'byteLength').get;
const nativeByteOffset = Object.getOwnPropertyDescriptor(
  byteViewPrototype, 'byteOffset').get;
const nativeBuffer = Object.getOwnPropertyDescriptor(
  byteViewPrototype, 'buffer').get;
function fixedKeyBytes(value, name, expectedLength, lengthError) {
  if (!types.isUint8Array(value))
    throw new TypeError(`${name} must be native bytes`);
  const length = nativeByteLength.call(value);
  if (length !== expectedLength) throw new TypeError(lengthError);
  const source = new Uint8Array(nativeBuffer.call(value),
    nativeByteOffset.call(value), length);
  const owned = Buffer.alloc(length);
  if (nativeByteLength.call(source) !== length)
    throw new TypeError(`${name} changed during snapshot copy`);
  owned.set(source);
  if (nativeByteLength.call(source) !== length)
    throw new TypeError(`${name} changed during snapshot copy`);
  return owned;
}
const mod = value => ((value % p) + p) % p;
const power = (base, exponent) => {
  let result = 1n;
  let factor = mod(base);
  for (let rest = exponent; rest > 0n; rest >>= 1n) {
    if (rest & 1n) result = result * factor % p;
    factor = factor * factor % p;
  }
  return result;
};
const invert = value => power(value, p - 2n);
const d = mod(-121665n * invert(121666n));
const sqrtMinusOne = power(2n, (p - 1n) / 4n);

// RFC 8032 section 5.1.3 decoding, with the non-canonical encodings rejected.
function decodePoint(raw) {
  let y = 0n;
  for (let index = 31; index >= 0; index--) y = (y << 8n) | BigInt(raw[index]);
  const sign = y >> 255n;
  y &= (1n << 255n) - 1n;
  if (y >= p) return null;
  const x2 = mod((y * y - 1n) * invert(d * y * y + 1n));
  if (x2 === 0n) return sign === 0n ? [0n, y] : null;
  let x = power(x2, (p + 3n) / 8n);
  if (mod(x * x) !== x2) x = mod(x * sqrtMinusOne);
  if (mod(x * x) !== x2) return null;
  if ((x & 1n) !== sign) x = p - x;
  return [x, y];
}

// Twisted Edwards doubling with a = -1; complete for points on the curve.
function double([x, y]) {
  const t = mod(d * x * x * y * y);
  return [mod(2n * x * y * invert(1n + t)), mod((y * y + x * x) * invert(1n - t))];
}

function hasSmallOrder(point) {
  const [x, y] = double(double(double(point)));
  return x === 0n && y === 1n;
}

// Rejects keys for which one signature can verify over unrelated inputs.
export function ed25519PublicKey(rawBytes, name) {
  const raw = fixedKeyBytes(rawBytes, name, 32, `${name} must be 32 bytes`);
  const point = decodePoint(raw);
  if (point === null)
    throw new TypeError(`${name} is not a canonical Ed25519 point`);
  if (hasSmallOrder(point))
    throw new TypeError(`${name} has small order`);
  return createPublicKey({key: Buffer.concat([spkiPrefix, raw]),
    format: 'der', type: 'spki'});
}

// Verifies a 64-byte signature under a key that passed the check above. OpenSSL decides by the
// equation without the cofactor. Only some versions of Node.js then refuse an R of small order,
// so this function refuses it in all of them.
export function verifyEd25519(message, key, signature) {
  signature = byteView(signature);
  const r = decodePoint(signature.subarray(0, 32));
  return r !== null && !hasSmallOrder(r) && verify(null, message, key, signature);
}

export function ed25519SpkiPublicKey(spkiDerBytes, name) {
  const der = fixedKeyBytes(spkiDerBytes, name, spkiPrefix.length + 32,
    `${name} must be exact Ed25519 SPKI DER`);
  if (!der.subarray(0, spkiPrefix.length).equals(spkiPrefix))
    throw new TypeError(`${name} must be exact Ed25519 SPKI DER`);
  return ed25519PublicKey(der.subarray(spkiPrefix.length), name);
}

export function ed25519RawPublicKey(keyObject) {
  return Buffer.from(keyObject.export({format: 'jwk'}).x, 'base64url');
}
