import {types} from 'node:util';

const prototype = Object.getPrototypeOf(Uint8Array.prototype);
const buffer = Object.getOwnPropertyDescriptor(prototype, 'buffer').get;
const offset = Object.getOwnPropertyDescriptor(prototype, 'byteOffset').get;
const length = Object.getOwnPropertyDescriptor(prototype, 'byteLength').get;

// Use TypedArray internal slots, including for Buffers and subclasses with shadowed properties.
export function byteView(value) {
  if (!types.isUint8Array(value)) throw new TypeError('The covered bytes are no bytes');
  return Buffer.from(buffer.call(value), offset.call(value), length.call(value));
}
