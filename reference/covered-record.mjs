// Shared by the tests whose example callers read covered records; no reference module imports it.
// Every error message is the name of the broken rule. A record that breaks one covers nothing.
import {jsonMarks, nestedTooDeeply} from './json-text.mjs';

const utf8 = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});
// A string that a colon follows is a name.
const colon = /[ \t\n\r]*:/y;

function requireUniqueNames(text) {
  const open = [];
  for (const [mark, start, end] of jsonMarks(text)) {
    colon.lastIndex = end;
    if (mark === '{') open.push(new Set());
    else if (mark === '[') open.push(null);
    else if (mark !== '"') open.pop();
    else if (colon.test(text)) {
      const name = JSON.parse(text.slice(start, end));
      if (open.at(-1).has(name)) throw new TypeError('record-repeated-name');
      open.at(-1).add(name);
    }
  }
}

// One JSON object in UTF-8, nested at most 64 levels deep, whose member names are unique in
// every object, after escapes.
// RFC 8259 says that names should be unique; that a repeated one is refused is a rule of
// this component. Members that the caller does not use are not limited otherwise.
export function readCoveredRecord(bytes) {
  let text;
  try {
    text = utf8.decode(bytes);
  } catch {
    throw new TypeError('record-utf-8');
  }
  if (text.startsWith('\ufeff')) throw new TypeError('record-bom');
  if (nestedTooDeeply(text)) throw new TypeError('record-depth');
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    throw new TypeError('record-json');
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value))
    throw new TypeError('record-object');
  requireUniqueNames(text);
  return value;
}

function hexBytes(value) {
  if (typeof value !== 'string' || !/^(?:[0-9a-f]{2})+$/.test(value))
    throw new TypeError('record-hex');
  return Buffer.from(value, 'hex');
}

function base64Bytes(value) {
  const bytes = typeof value === 'string' ? Buffer.from(value, 'base64') : Buffer.alloc(0);
  if (bytes.length === 0 || bytes.toString('base64') !== value)
    throw new TypeError('record-base64');
  return bytes;
}

function withFormat(bytes, format) {
  const record = readCoveredRecord(bytes);
  if (record.format !== format) throw new TypeError('record-format');
  return record;
}

export function readOperationRecord(bytes) {
  const {keyGeneration, signingOperation} = readCoveredRecord(bytes);
  return {signature: hexBytes(signingOperation?.signatureHex),
    publicKey: hexBytes(keyGeneration?.cosePublicKeyHex),
    content: hexBytes(signingOperation?.tbsHex)};
}

// The JWS key can be absent; null is no base64 value.
export function readRenewalRecord(bytes) {
  const record = withFormat(bytes, 'synthetic-first-token-renewal-record-v1');
  const jwsKey = record.jwsPublicKeySpkiDerBase64;
  return {snapshot: base64Bytes(record.outerSnapshotBase64),
    root: base64Bytes(record.timestampRootCertificateDerBase64),
    jwsKey: jwsKey === undefined ? undefined : base64Bytes(jwsKey)};
}

export const readCheckpointRecord = bytes =>
  logRecord(bytes, 'synthetic-log-checkpoint-record-v1');
// The same members for an ML-DSA-87 log whose times are a source of coverage.
export const readLogTimeRecord = bytes => logRecord(bytes, 'synthetic-log-time-record-v1');

function logRecord(bytes, format) {
  const record = withFormat(bytes, format);
  const notes = record.checkpointNotesBase64;
  if (!Array.isArray(notes)) throw new TypeError('record-array');
  return {publicKeyRawHex: hexBytes(record.publicKeyRawHex).toString('hex'),
    notes: notes.map(base64Bytes)};
}

export function readTokenRenewalRecord(bytes) {
  const record = withFormat(bytes, 'synthetic-token-renewal-record-v1');
  return {token: base64Bytes(record.tokenDerBase64),
    root: base64Bytes(record.rootCertificateDerBase64)};
}
