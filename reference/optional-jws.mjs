import {createHash, verify} from 'node:crypto';
import {types} from 'node:util';
import {ed25519SpkiPublicKey} from './ed25519-public-key.mjs';

const strictUtf8 = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});
const byteViewPrototype = Object.getPrototypeOf(Uint8Array.prototype);
const nativeByteLength = Object.getOwnPropertyDescriptor(
  byteViewPrototype, 'byteLength').get;
const nativeByteOffset = Object.getOwnPropertyDescriptor(
  byteViewPrototype, 'byteOffset').get;
const nativeBuffer = Object.getOwnPropertyDescriptor(
  byteViewPrototype, 'buffer').get;

function ownedBytes(value, name) {
  if (!types.isUint8Array(value))
    throw new TypeError(`${name} must be native bytes`);
  const length = nativeByteLength.call(value);
  let source;
  try {
    source = new Uint8Array(nativeBuffer.call(value),
      nativeByteOffset.call(value), length);
  } catch (cause) {
    throw new TypeError(`${name} changed during snapshot copy`, {cause});
  }
  const owned = Buffer.alloc(length);
  if (nativeByteLength.call(source) !== length)
    throw new TypeError(`${name} changed during snapshot copy`);
  try {
    Uint8Array.prototype.set.call(owned, source);
  } catch (cause) {
    throw new TypeError(`${name} changed during snapshot copy`, {cause});
  }
  if (nativeByteLength.call(source) !== length)
    throw new TypeError(`${name} changed during snapshot copy`);
  return owned;
}

function ownedSignatureBytes(value) {
  const length = nativeByteLength.call(value);
  if (length !== 64)
    throw new TypeError('Signature does not verify over the exact JWS signing input');
  const source = new Uint8Array(nativeBuffer.call(value),
    nativeByteOffset.call(value), length);
  const owned = Buffer.alloc(length);
  if (nativeByteLength.call(source) !== length)
    throw new TypeError('Signature changed during snapshot copy');
  try {
    Uint8Array.prototype.set.call(owned, source);
  } catch (cause) {
    throw new TypeError('Signature changed during snapshot copy', {cause});
  }
  if (nativeByteLength.call(source) !== length)
    throw new TypeError('Signature changed during snapshot copy');
  return owned;
}

// A synthetic Ed25519-only application option, not a WebAuthn extension output.
export function prepareSyntheticCompactJws(protectedHeaderBytes, payloadBytes) {
  const header = ownedBytes(protectedHeaderBytes, 'protected header');
  const payload = ownedBytes(payloadBytes, 'payload');
  const headerText = strictUtf8.decode(header);
  if (!/^\{[\x20\t\r\n]*"alg"[\x20\t\r\n]*:[\x20\t\r\n]*"EdDSA"[\x20\t\r\n]*\}$/.test(headerText))
    throw new TypeError('This synthetic option requires a protected EdDSA header');
  const signingInput = ownedBytes(Buffer.from(
    `${header.toString('base64url')}.${payload.toString('base64url')}`, 'ascii'),
  'JWS signing input');
  return Object.freeze({
    toBeSignedBytes: () => ownedBytes(signingInput, 'JWS signing input'),
    complete(signatureBytes, publicKeySpkiDer) {
      if (!types.isUint8Array(signatureBytes))
        throw new TypeError('signature must be native bytes');
      const publicKey = ed25519SpkiPublicKey(publicKeySpkiDer, 'public key');
      const signature = ownedSignatureBytes(signatureBytes);
      if (!verify(null, signingInput, publicKey, signature))
        throw new TypeError('Signature does not verify over the exact JWS signing input');
      const completeBytes = ownedBytes(Buffer.concat([
        signingInput, Buffer.from('.', 'ascii'),
        Buffer.from(signature.toString('base64url'), 'ascii'),
      ]), 'complete compact JWS');
      return Object.freeze({
        serializedBytes: () => ownedBytes(completeBytes, 'complete compact JWS'),
        sha256Imprint: () => createHash('sha256').update(completeBytes).digest('hex'),
      });
    },
  });
}
