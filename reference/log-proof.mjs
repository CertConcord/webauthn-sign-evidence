import {createHash, createPublicKey, verify} from 'node:crypto';
import {types} from 'node:util';
import {ed25519PublicKey, verifyEd25519} from './ed25519-public-key.mjs';
import {nestedTooDeeply} from './json-text.mjs';

// Without ignoreBOM the decoder drops a leading U+FEFF, which can belong to a log origin.
const utf8 = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true});
const label = Buffer.alloc(7);
label.write('CCWSL1\0', 'ascii');
const recordLabel = Buffer.alloc(7);
recordLabel.write('CCWRL1\0', 'ascii');
// The name identifies the field layout. The one tile can be partial or full.
const artifactFormat = 'synthetic-one-partial-tile-proof-v1';
const artifactKeys = ['format', 'entryIndex', 'checkpointNoteBase64',
  'entryBundleBase64', 'levelZeroTileBase64', 'inclusionPathHex',
  'consistencyPathHex'];
const localInputBound = 131072;
const fullTileWidth = 256;
const byteViewPrototype = Object.getPrototypeOf(Uint8Array.prototype);
const nativeByteLength = Object.getOwnPropertyDescriptor(
  byteViewPrototype, 'byteLength').get;
const nativeByteOffset = Object.getOwnPropertyDescriptor(
  byteViewPrototype, 'byteOffset').get;
const nativeBuffer = Object.getOwnPropertyDescriptor(
  byteViewPrototype, 'buffer').get;
const NativeUint8Array = Uint8Array;
const nativeSet = Uint8Array.prototype.set;
const sha256 = bytes => createHash('sha256').update(bytes).digest();
const nodeHash = (left, right) => sha256(Buffer.concat([Buffer.from([1]), left, right]));
const leafHash = entry => sha256(Buffer.concat([Buffer.from([0]), entry]));

function bytes(value, name, bound) {
  if (!types.isUint8Array(value)) throw new TypeError(name + ' must be native bytes');
  if (!bound) {
    const length = nativeByteLength.call(value);
    let source;
    try {
      source = new NativeUint8Array(nativeBuffer.call(value),
        nativeByteOffset.call(value), length);
    } catch (cause) {
      throw new TypeError(name + ' changed during snapshot copy', {cause});
    }
    const owned = Buffer.alloc(length);
    if (nativeByteLength.call(source) !== length)
      throw new TypeError(name + ' changed during snapshot copy');
    try {
      nativeSet.call(owned, source);
    } catch (cause) {
      throw new TypeError(name + ' changed during snapshot copy', {cause});
    }
    if (nativeByteLength.call(source) !== length)
      throw new TypeError(name + ' changed during snapshot copy');
    return owned;
  }
  const offset = nativeByteOffset.call(value);
  const backing = nativeBuffer.call(value);
  const length = nativeByteLength.call(value);
  if (length < bound.minimum || length > bound.maximum)
    throw new TypeError(bound.error);
  // Keep both the source view and owned destination at the admitted extent.
  // A length-tracking view may grow after the intrinsic length check.
  const source = new Uint8Array(backing, offset, length);
  const owned = Buffer.alloc(length);
  if (nativeByteLength.call(source) !== length)
    throw new TypeError(name + ' changed during snapshot copy');
  owned.set(source);
  if (nativeByteLength.call(source) !== length)
    throw new TypeError(name + ' changed during snapshot copy');
  return owned;
}

function hex32(value, name) {
  if (typeof value !== 'string' || !/^[0-9a-f]{64}$/.test(value))
    throw new TypeError(name + ' must be a 32-byte lowercase hex hash');
  return Buffer.from(value, 'hex');
}

function canonicalBase64(value, name) {
  if (typeof value !== 'string' || !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value))
    throw new TypeError(name + ' must be canonical base64');
  const decoded = Buffer.from(value, 'base64');
  if (decoded.toString('base64') !== value)
    throw new TypeError(name + ' must be canonical base64');
  return bytes(decoded, name);
}

function largestPowerBelow(n) {
  let power = 1;
  while (power * 2 < n) power *= 2;
  return power;
}

function inclusionNodeCount(index, size) {
  if (size === 1) return 0;
  const split = largestPowerBelow(size);
  return 1 + (index < split ? inclusionNodeCount(index, split) :
    inclusionNodeCount(index - split, size - split));
}

function consistencyNodeCount(oldSize, newSize, known) {
  if (oldSize === newSize) return known ? 0 : 1;
  const split = largestPowerBelow(newSize);
  return 1 + (oldSize <= split ? consistencyNodeCount(oldSize, split, known) :
    consistencyNodeCount(oldSize - split, newSize - split, false));
}

function pathNodes(pathHex, expected, kind) {
  if (!Array.isArray(pathHex))
    throw new TypeError(`${kind[0].toUpperCase()}${kind.slice(1)} path must be an array`);
  const supplied = pathHex.length;
  if (!Number.isSafeInteger(supplied) || supplied < 0)
    throw new TypeError(`Invalid ${kind} path length`);
  if (supplied < expected) throw new TypeError(`Short ${kind} path`);
  if (supplied > expected) throw new TypeError(`Long ${kind} path`);
  const path = [];
  for (let index = 0; index < expected; index++)
    path.push(hex32(pathHex[index], `${kind} node ${index}`));
  return path;
}

function merkleRoot(hashes) {
  if (hashes.length === 1) return hashes[0];
  const split = largestPowerBelow(hashes.length);
  return nodeHash(merkleRoot(hashes.slice(0, split)),
    merkleRoot(hashes.slice(split)));
}

// Folds a path into the root. Width 1 starts at the leaf. The full tile width starts
// at the root of the level-zero tile that holds the entry: a tree splits at powers
// of two, so each such tile, partial or full, is one subtree.
function auditRoot(start, index, size, path, width) {
  let cursor = 0;
  const visit = (hash, i, n) => {
    if (n <= width) return hash;
    const split = largestPowerBelow(n);
    if (i < split) {
      const left = visit(hash, i, split);
      if (cursor >= path.length) throw new TypeError('Short inclusion path');
      return nodeHash(left, path[cursor++]);
    }
    const right = visit(hash, i - split, n - split);
    if (cursor >= path.length) throw new TypeError('Short inclusion path');
    return nodeHash(path[cursor++], right);
  };
  const root = visit(start, index, size);
  if (cursor !== path.length) throw new TypeError('Long inclusion path');
  return root;
}

function consistencyRoots(oldRoot, oldSize, newSize, pathHex) {
  const path = pathNodes(pathHex,
    consistencyNodeCount(oldSize, newSize, true), 'consistency');
  let cursor = 0;
  const next = () => {
    if (cursor >= path.length) throw new TypeError('Short consistency path');
    return path[cursor++];
  };
  // Reconstruct both roots from RFC 6962 SUBPROOF(m, D[n], b).
  const visit = (m, n, known) => {
    if (m === n) {
      const root = known ? oldRoot : next();
      return {old: root, current: root};
    }
    const split = largestPowerBelow(n);
    if (m <= split) {
      const left = visit(m, split, known);
      return {old: left.old, current: nodeHash(left.current, next())};
    }
    const right = visit(m - split, n - split, false);
    const left = next();
    return {old: nodeHash(left, right.old),
      current: nodeHash(left, right.current)};
  };
  const roots = visit(oldSize, newSize, true);
  if (cursor !== path.length) throw new TypeError('Long consistency path');
  return roots;
}

// ML-DSA-87 checkpoints of a self-operated log, or of an external log that has
// moved to ML-DSA-87 (C2SP tlog-checkpoint and
// tlog-cosignature at a29318317776ae8a0e65ff45cfe450fd935a1aca). The log signs a
// CosignedSubtree as its own cosigner, so the key name is the log origin. Until
// C2SP assigns a one-byte type, the signed-note type is 0xff followed by a fixed
// identifier, shared with the tlog-cosignature-ml-dsa component.
export const MLDSA87_PRIVATE_SIGNATURE_TYPE_HEX = Buffer.concat([
  Buffer.from([0xff]), Buffer.from('certconcord/tlog-ml-dsa-87/v1', 'ascii'),
]).toString('hex');
const mlDsa87SpkiPrefix = Buffer.from('30820a32300b060960864801650304031303820a2100', 'hex');
// Signed Note forbids any Unicode space in a key name; this reads it as the Unicode
// property White_Space, which has U+0085 and lacks U+FEFF, unlike \s.
const signatureLine = /^— ([^\p{White_Space}+]+) ([A-Za-z0-9+/]+={0,2})$/u;
const mlDsa87PublicKeyBytes = 2592;
const mlDsa87SignatureBytes = 4627;
const cosignedSubtreeLabel = Buffer.from('subtree/v1\n\0', 'ascii');

export function mlDsa87SignedNoteKeyId(name, rawPublicKey) {
  return createHash('sha256').update(Buffer.concat([
    Buffer.from(name, 'utf8'), Buffer.from([0x0a]),
    Buffer.from(MLDSA87_PRIVATE_SIGNATURE_TYPE_HEX, 'hex'), Buffer.from(rawPublicKey),
  ])).digest().subarray(0, 4);
}

function uint64(value) {
  const encoded = Buffer.alloc(8);
  encoded.writeBigUInt64BE(BigInt(value));
  return encoded;
}

function shortOpaque(value, name) {
  const encoded = Buffer.from(value, 'utf8');
  if (encoded.length < 1 || encoded.length > 255)
    throw new TypeError(name + ' must be 1 to 255 bytes');
  return Buffer.concat([Buffer.from([encoded.length]), encoded]);
}

function cosignedSubtree(origin, timestamp, size, root) {
  return Buffer.concat([cosignedSubtreeLabel, shortOpaque(origin, 'cosigner name'),
    uint64(timestamp), shortOpaque(origin, 'log origin'), uint64(0), uint64(size), root]);
}

function mlDsa87Checkpoint(source, lines, signatures, origin, size, root, trust) {
  if (trust.keyName !== origin)
    throw new TypeError('ML-DSA-87 log key name must equal the log origin');
  if (typeof trust.publicKeyRawHex !== 'string' ||
      !/^[0-9a-f]+$/.test(trust.publicKeyRawHex) ||
      trust.publicKeyRawHex.length !== 2 * mlDsa87PublicKeyBytes)
    throw new TypeError('Trusted ML-DSA-87 log key must be 2592 raw bytes in lowercase hex');
  const raw = Buffer.from(trust.publicKeyRawHex, 'hex');
  const key = createPublicKey({key: Buffer.concat([mlDsa87SpkiPrefix, raw]),
    format: 'der', type: 'spki'});
  if (key.asymmetricKeyType !== 'ml-dsa-87')
    throw new TypeError('Trusted log key is not ML-DSA-87');
  if (typeof trust.keyIdHex !== 'string' || !/^[0-9a-f]{8}$/.test(trust.keyIdHex))
    throw new TypeError('Trusted log key ID must be four lowercase hex bytes');
  const keyId = Buffer.from(trust.keyIdHex, 'hex');
  if (!keyId.equals(mlDsa87SignedNoteKeyId(origin, raw)))
    throw new TypeError('ML-DSA-87 log key ID is not derived from name, type and key');
  // The signature covers only the first three lines. An extension line would
  // look authenticated without being signed, so it voids this signature.
  const unsignedExtension = lines.length !== 3;
  let timestamp = null;
  const seenSignatures = new Set();
  for (const line of signatures) {
    const match = signatureLine.exec(line);
    if (!match) throw new TypeError('Malformed signed-note signature line');
    const signature = canonicalBase64(match[2], 'note signature');
    if (signature.length < 4) throw new TypeError('Short note signature');
    const identity = JSON.stringify([match[1], signature.subarray(0, 4).toString('hex')]);
    if (seenSignatures.has(identity))
      throw new TypeError('Duplicate checkpoint signature identity');
    seenSignatures.add(identity);
    if (match[1] !== trust.keyName || !signature.subarray(0, 4).equals(keyId))
      continue;
    if (unsignedExtension) continue;
    if (signature.length !== 4 + 8 + mlDsa87SignatureBytes)
      throw new TypeError('Invalid trusted checkpoint signature');
    const signedAt = signature.readBigUInt64BE(4);
    if (signedAt === 0n) throw new TypeError('ML-DSA-87 checkpoint timestamp is zero');
    if (signedAt > BigInt(trust.at) + BigInt(trust.maxFutureSkew))
      throw new TypeError('ML-DSA-87 checkpoint timestamp is in the future');
    if (!verify(null, cosignedSubtree(origin, signedAt, size, root), key,
      signature.subarray(12)))
      throw new TypeError('Invalid trusted checkpoint signature');
    timestamp = signedAt;
  }
  if (timestamp === null) throw new TypeError('No trusted checkpoint signature');
  return {size, root, noteSha256: sha256(source).toString('hex'),
    timestamp: timestamp.toString()};
}

function signedCheckpoint(rawBytes, trust) {
  const source = bytes(rawBytes, 'checkpoint', {minimum: 1,
    maximum: localInputBound,
    error: 'Checkpoint is empty or outside the synthetic size bound'});
  const raw = utf8.decode(source);
  if (/[\x00-\x09\x0b-\x1f]/.test(raw))
    throw new TypeError('Checkpoint contains a forbidden control character');
  const split = raw.lastIndexOf('\n\n');
  if (split < 0 || !raw.endsWith('\n'))
    throw new TypeError('Malformed signed note');
  const noteText = raw.slice(0, split + 1);
  const byteSplit = source.lastIndexOf(Buffer.from('\n\n', 'ascii'));
  if (byteSplit < 0) throw new TypeError('Malformed signed note bytes');
  const noteTextBytes = source.subarray(0, byteSplit + 1);
  if (utf8.decode(noteTextBytes) !== noteText)
    throw new TypeError('Signed note text differs from original bytes');
  const signatures = raw.slice(split + 2, -1).split('\n');
  if (signatures.length < 1 || signatures.length > 16)
    throw new TypeError('Unexpected number of note signatures');
  const lines = noteText.slice(0, -1).split('\n');
  if (lines.length < 3 || lines.some(line => line.length === 0))
    throw new TypeError('Malformed checkpoint text');
  const [origin, sizeText, rootText] = lines;
  if (origin !== trust.origin) throw new TypeError('Unexpected checkpoint origin');
  if (!/^(?:0|[1-9][0-9]*)$/.test(sizeText))
    throw new TypeError('Noncanonical checkpoint size');
  const size = Number(sizeText);
  if (!Number.isSafeInteger(size) || size < 1)
    throw new TypeError('Checkpoint size must be a positive safe integer');
  const root = canonicalBase64(rootText, 'checkpoint root');
  if (root.length !== 32) throw new TypeError('Checkpoint root must be 32 bytes');
  if (trust.signatureScheme === 'ml-dsa-87')
    return mlDsa87Checkpoint(source, lines, signatures, origin, size, root, trust);
  const publicKey = hex32(trust.publicKeyRawHex, 'trusted log public key');
  // Signed Note recommends deriving IDs; it does not require that derivation.
  if (typeof trust.keyIdHex !== 'string' || !/^[0-9a-f]{8}$/.test(trust.keyIdHex))
    throw new TypeError('Trusted log key ID must be four lowercase hex bytes');
  const keyId = Buffer.from(trust.keyIdHex, 'hex');
  const key = ed25519PublicKey(publicKey, 'trusted log public key');
  let signatureHash = null;
  const seenSignatures = new Set();
  for (const line of signatures) {
    const match = signatureLine.exec(line);
    if (!match) throw new TypeError('Malformed signed-note signature line');
    const signature = canonicalBase64(match[2], 'note signature');
    if (signature.length < 4) throw new TypeError('Short note signature');
    const identity = JSON.stringify([match[1], signature.subarray(0, 4).toString('hex')]);
    if (seenSignatures.has(identity))
      throw new TypeError('Duplicate checkpoint signature identity');
    seenSignatures.add(identity);
    if (match[1] !== trust.keyName || !signature.subarray(0, 4).equals(keyId))
      continue;
    if (signature.length !== 68 ||
        !verifyEd25519(noteTextBytes, key, signature.subarray(4)))
      throw new TypeError('Invalid trusted checkpoint signature');
    signatureHash = sha256(signature.subarray(4)).toString('hex');
  }
  if (signatureHash === null) throw new TypeError('No trusted checkpoint signature');
  return {size, root, noteSha256: sha256(source).toString('hex'), signatureHash};
}

function bundleEntries(bundleBytes, count) {
  const source = bytes(bundleBytes, 'entry bundle', {minimum: 0,
    maximum: count * (2 + 65535),
    error: 'Entry bundle exceeds signed checkpoint size bound'});
  const entries = [];
  let offset = 0;
  while (offset < source.length) {
    if (source.length - offset < 2) throw new TypeError('Truncated entry length');
    const length = source.readUInt16BE(offset);
    offset += 2;
    if (length > source.length - offset)
      throw new TypeError('Truncated log entry');
    entries.push(source.subarray(offset, offset + length));
    offset += length;
  }
  if (entries.length !== count) throw new TypeError('Entry count differs from checkpoint');
  return entries;
}

export function syntheticJwsLogEntry(jwsBytes) {
  const jws = bytes(jwsBytes, 'complete compact JWS');
  if (jws.length === 0 || !jws.every(value => value < 0x80))
    throw new TypeError('Complete compact JWS must be nonempty ASCII bytes');
  return bytes(Buffer.concat([label, sha256(jws)]), 'synthetic log entry');
}

// The entry for the exact bytes of any other record. Its label differs, so a digest of a
// record is never read as that of a JWS.
export function syntheticRecordLogEntry(recordBytes) {
  const record = bytes(recordBytes, 'complete record', {minimum: 1, maximum: localInputBound,
    error: 'Complete record is empty or outside the synthetic size bound'});
  return bytes(Buffer.concat([recordLabel, sha256(record)]), 'synthetic log entry');
}

// This narrow JSON encoding is byte-canonical within the synthetic fixture.
// The re-encoding check rejects duplicate names before they can affect a claim.
export function restoreSyntheticLogProofArtifact(artifactBytes) {
  const source = bytes(artifactBytes, 'log proof artifact', {minimum: 1,
    maximum: localInputBound,
    error: 'Log proof artifact is empty or too long'});
  if (source.subarray(0, 3).equals(Buffer.from([0xef, 0xbb, 0xbf])))
    throw new TypeError('Malformed synthetic log proof artifact BOM');
  const raw = utf8.decode(source);
  if (nestedTooDeeply(raw)) throw new TypeError('Log proof artifact is nested too deeply');
  let value;
  try {
    value = JSON.parse(raw);
  } catch {
    throw new TypeError('Malformed synthetic log proof artifact');
  }
  if (value === null || typeof value !== 'object' || Array.isArray(value) ||
      JSON.stringify(value) !== raw ||
      JSON.stringify(Object.keys(value)) !== JSON.stringify(artifactKeys) ||
      value.format !== artifactFormat ||
      !Number.isSafeInteger(value.entryIndex) || value.entryIndex < 0 ||
      !Array.isArray(value.inclusionPathHex) ||
      !Array.isArray(value.consistencyPathHex))
    throw new TypeError('Noncanonical synthetic log proof artifact');
  return {
    entryIndex: value.entryIndex,
    checkpointNoteBytes: canonicalBase64(value.checkpointNoteBase64, 'checkpoint'),
    entryBundleBytes: canonicalBase64(value.entryBundleBase64, 'entry bundle'),
    levelZeroTileBytes: canonicalBase64(value.levelZeroTileBase64, 'level-zero tile'),
    inclusionPathHex: value.inclusionPathHex.map((item, i) =>
      hex32(item, `inclusion node ${i}`).toString('hex')),
    consistencyPathHex: value.consistencyPathHex.map((item, i) =>
      hex32(item, `consistency node ${i}`).toString('hex')),
  };
}

// Reads each policy field once, before any proof accessor can run.
function logTrust(policy, noteField, noteName) {
  // Own the separately accepted checkpoint bytes before any proof accessor can run.
  const noteBytes = bytes(policy[noteField], noteName, {minimum: 1,
    maximum: localInputBound,
    error: 'Checkpoint is empty or outside the synthetic size bound'});
  // Use one trust identity for both checkpoints.
  const trust = {
    origin: policy.origin,
    keyName: policy.keyName,
    keyIdHex: policy.keyIdHex,
    publicKeyRawHex: policy.publicKeyRawHex,
  };
  if (typeof trust.origin !== 'string' || typeof trust.keyName !== 'string')
    throw new TypeError('Proof and independent log policy are required');
  // Ed25519 is the external-log default. ML-DSA-87 is a self-operated log or an
  // external log that has moved to ML-DSA-87.
  const scheme = policy.signatureScheme;
  if (scheme !== undefined && scheme !== 'ed25519-external' && scheme !== 'ml-dsa-87')
    throw new TypeError('Unsupported log signature scheme');
  if (scheme === 'ml-dsa-87') {
    const at = policy.at;
    const {maxFutureSkew = 30} = policy;  // Read once, as the other members.
    if (!Number.isSafeInteger(at) || at < 0)
      throw new TypeError('ML-DSA-87 log policy requires a nonnegative integer time');
    if (!Number.isSafeInteger(maxFutureSkew) || maxFutureSkew < 0)
      throw new TypeError('ML-DSA-87 future skew must be a nonnegative integer');
    Object.assign(trust, {signatureScheme: scheme, at, maxFutureSkew});
  }
  return {trust, noteBytes};
}

// Checks the entry against the bundle, the tile, the inclusion path and the root of
// one signed checkpoint, and returns its leaf hash.
function includedLeaf(proof, index, checkpoint, expectedEntry) {
  if (!Number.isSafeInteger(index) || index < 0 || index >= checkpoint.size)
    throw new TypeError('Log entry index is outside the signed tree');
  // Bit operators would cut an index to 32 bits.
  const tileStart = Math.floor(index / fullTileWidth) * fullTileWidth;
  const position = index % fullTileWidth;
  const width = Math.min(fullTileWidth, checkpoint.size - tileStart);
  const entries = bundleEntries(proof.entryBundleBytes, width);
  if (!entries[position].equals(expectedEntry))
    throw new TypeError('Logged entry differs from the complete JWS digest entry');
  const tileWidth = 32 * width;
  const tile = bytes(proof.levelZeroTileBytes, 'level-zero tile',
    {minimum: tileWidth, maximum: tileWidth,
      error: `Level-zero ${width === fullTileWidth ? 'full' : 'partial'} tile has wrong width`});
  const hashes = entries.map((entry, index) => {
    const hash = leafHash(entry);
    if (!hash.equals(tile.subarray(index * 32, (index + 1) * 32)))
      throw new TypeError('Entry bundle and level-zero tile disagree');
    return hash;
  });
  const tileRoot = merkleRoot(hashes);
  if (checkpoint.size < fullTileWidth && !tileRoot.equals(checkpoint.root))
    throw new TypeError('Tile does not reconstruct signed checkpoint root');
  const inclusionPath = pathNodes(proof.inclusionPathHex,
    inclusionNodeCount(index, checkpoint.size), 'inclusion');
  if (checkpoint.size >= fullTileWidth) {
    const upperPath = inclusionPath.slice(inclusionNodeCount(position, width));
    if (!auditRoot(tileRoot, index, checkpoint.size, upperPath, fullTileWidth).equals(checkpoint.root))
      throw new TypeError('Tile does not reach signed checkpoint root');
  }
  if (!auditRoot(hashes[position], index, checkpoint.size, inclusionPath, 1).equals(checkpoint.root))
    throw new TypeError('Inclusion path does not reach signed checkpoint root');
  return hashes[position];
}

// Offline verification with the one level-zero tile that holds the entry. Trust
// comes solely from policy.
// The caller must validate policy.origin against C2SP Checkpoints v1.1.0 origin
// syntax before this call; this sample checks only its exact signed equality.
export function verifySyntheticTiledLogProof(jwsBytes, proof, policy) {
  return tiledLogProof(syntheticJwsLogEntry, jwsBytes, proof, policy);
}

// The same verification for the entry of syntheticRecordLogEntry.
export function verifySyntheticRecordLogProof(recordBytes, proof, policy) {
  return tiledLogProof(syntheticRecordLogEntry, recordBytes, proof, policy);
}

function tiledLogProof(logEntry, loggedBytes, proof, policy, seen = {}) {
  if (proof === null || typeof proof !== 'object' ||
      policy === null || typeof policy !== 'object')
    throw new TypeError('Proof and independent log policy are required');
  const {trust, noteBytes: previousCheckpointNoteBytes} = logTrust(policy,
    'previousCheckpointNoteBytes', 'previous checkpoint');
  seen.publicKeyRawHex = trust.publicKeyRawHex;
  const expectedEntry = logEntry(loggedBytes);
  const index = proof.entryIndex;
  const current = signedCheckpoint(proof.checkpointNoteBytes, trust);
  const previous = signedCheckpoint(previousCheckpointNoteBytes, trust);
  if (!(previous.size <= current.size))
    throw new TypeError('Previous checkpoint is larger than the current checkpoint');
  // A cosignature states the largest tree its cosigner has seen as of its time, so
  // a smaller tree cannot carry the later time. Equal times do not conflict, nor
  // do two signatures over one tree in either order.
  if (trust.signatureScheme === 'ml-dsa-87' && previous.size < current.size &&
      BigInt(previous.timestamp) > BigInt(current.timestamp))
    throw new TypeError('Previous ML-DSA-87 checkpoint is later than the current checkpoint');
  const hash = includedLeaf(proof, index, current, expectedEntry);
  const consistency = consistencyRoots(previous.root, previous.size,
    current.size, proof.consistencyPathHex);
  if (!consistency.old.equals(previous.root) ||
      !consistency.current.equals(current.root))
    throw new TypeError('Checkpoint consistency proof failed');
  return Object.freeze({
    entrySha256: sha256(expectedEntry).toString('hex'),
    leafSha256: hash.toString('hex'),
    previousSize: previous.size,
    currentSize: current.size,
    index,
    previousCheckpointSha256: previous.noteSha256,
    checkpointSha256: current.noteSha256,
    ...(trust.signatureScheme === 'ml-dsa-87' ? {
      previousCheckpointTimestamp: previous.timestamp,
      checkpointTimestamp: current.timestamp,
    } : {
      // External-log Ed25519 is verification only; a caller with an
      // evaluation time applies the classical deadline to these signatures.
      classicalSignatures: Object.freeze([previous, current].map(checkpoint =>
        Object.freeze({algorithm: 'ed25519', role: 'log-checkpoint',
          signatureHash: checkpoint.signatureHash}))),
    }),
  });
}

// Verifies a stored proof whose checkpoint is older and smaller than the checkpoint that
// the caller has accepted since. laterConsistencyPathHex connects the two; the
// consistency path inside the proof belongs to an earlier step and is not read. The
// result does not replace the accepted checkpoint.
export function verifySyntheticOlderLogProof(jwsBytes, proof, laterConsistencyPathHex, policy) {
  return olderLogProof(syntheticJwsLogEntry, jwsBytes, proof, laterConsistencyPathHex, policy);
}

// The same verification for the entry of syntheticRecordLogEntry.
export function verifySyntheticOlderRecordLogProof(recordBytes, proof, laterConsistencyPathHex,
  policy) {
  return olderLogProof(syntheticRecordLogEntry, recordBytes, proof, laterConsistencyPathHex, policy);
}

function olderLogProof(logEntry, loggedBytes, proof, laterConsistencyPathHex, policy, seen = {}) {
  if (proof === null || typeof proof !== 'object' ||
      policy === null || typeof policy !== 'object')
    throw new TypeError('Proof and independent log policy are required');
  const {trust, noteBytes: acceptedCheckpointNoteBytes} = logTrust(policy,
    'acceptedCheckpointNoteBytes', 'accepted checkpoint');
  seen.publicKeyRawHex = trust.publicKeyRawHex;
  const expectedEntry = logEntry(loggedBytes);
  const index = proof.entryIndex;
  const older = signedCheckpoint(proof.checkpointNoteBytes, trust);
  const accepted = signedCheckpoint(acceptedCheckpointNoteBytes, trust);
  if (!(older.size < accepted.size))
    throw new TypeError('Accepted checkpoint is not larger than the checkpoint of the proof');
  if (trust.signatureScheme === 'ml-dsa-87' &&
      BigInt(older.timestamp) > BigInt(accepted.timestamp))
    throw new TypeError('ML-DSA-87 checkpoint of the proof is later than the accepted checkpoint');
  const hash = includedLeaf(proof, index, older, expectedEntry);
  const consistency = consistencyRoots(older.root, older.size, accepted.size,
    laterConsistencyPathHex);
  if (!consistency.old.equals(older.root) || !consistency.current.equals(accepted.root))
    throw new TypeError('Checkpoint consistency proof failed');
  return Object.freeze({
    entrySha256: sha256(expectedEntry).toString('hex'),
    leafSha256: hash.toString('hex'),
    index,
    checkpointSize: older.size,
    checkpointSha256: older.noteSha256,
    acceptedSize: accepted.size,
    acceptedCheckpointSha256: accepted.noteSha256,
    ...(trust.signatureScheme === 'ml-dsa-87' ? {
      checkpointTimestamp: older.timestamp,
      acceptedCheckpointTimestamp: accepted.timestamp,
    } : {
      classicalSignatures: Object.freeze([older, accepted].map(checkpoint =>
        Object.freeze({algorithm: 'ed25519', role: 'log-checkpoint',
          signatureHash: checkpoint.signatureHash}))),
    }),
  });
}

// Runs one step of a key change and returns its result with both of its checkpoints.
function keyChangeStep(logEntry, loggedBytes, step) {
  const {proof, policy, laterConsistencyPathHex} = step ?? {};
  const seen = {};  // The key that the step verified with, so that the policy is not read again.
  if (laterConsistencyPathHex === undefined) {
    const result = tiledLogProof(logEntry, loggedBytes, proof, policy, seen);
    return {result, seen,
      from: {size: result.previousSize, time: result.previousCheckpointTimestamp,
        sha256: result.previousCheckpointSha256},
      to: {size: result.currentSize, time: result.checkpointTimestamp,
        sha256: result.checkpointSha256}};
  }
  const result = olderLogProof(logEntry, loggedBytes, proof, laterConsistencyPathHex, policy, seen);
  return {result, seen,
    from: {size: result.checkpointSize, time: result.checkpointTimestamp,
      sha256: result.checkpointSha256},
    to: {size: result.acceptedSize, time: result.acceptedCheckpointTimestamp,
      sha256: result.acceptedCheckpointSha256}};
}

// Verifies a proof across a change of the log from one ML-DSA-87 key to another. The old
// key verifies up to one checkpoint that both keys have signed, and the new key from it.
// Each step takes {proof, policy} of verifySyntheticTiledLogProof, or with
// laterConsistencyPathHex the inputs of verifySyntheticOlderLogProof. A step compares only
// the times of one key, so this function compares the times across the two keys.
export function verifySyntheticLogKeyChange(jwsBytes, oldKeyStep, newKeyStep) {
  return logKeyChange(syntheticJwsLogEntry, jwsBytes, oldKeyStep, newKeyStep);
}

// The same verification for the entry of syntheticRecordLogEntry.
export function verifySyntheticRecordLogKeyChange(recordBytes, oldKeyStep, newKeyStep) {
  return logKeyChange(syntheticRecordLogEntry, recordBytes, oldKeyStep, newKeyStep);
}

function logKeyChange(logEntry, loggedBytes, oldKeyStep, newKeyStep) {
  const before = keyChangeStep(logEntry, loggedBytes, oldKeyStep);
  const after = keyChangeStep(logEntry, loggedBytes, newKeyStep);
  if (before.to.time === undefined || after.from.time === undefined)
    throw new TypeError('A log key change requires two ML-DSA-87 steps');
  if (before.seen.publicKeyRawHex === after.seen.publicKeyRawHex)
    throw new TypeError('The two steps of a log key change have the same key');
  if (before.to.sha256 !== after.from.sha256)
    throw new TypeError('The two steps of a log key change do not share one checkpoint');
  // Two signatures over one tree do not contradict each other in either order.
  for (const old of [before.from, before.to])
    for (const next of [after.from, after.to])
      if (old.size < next.size && BigInt(old.time) > BigInt(next.time))
        throw new TypeError('Old log key signed a smaller tree later than the new log key signed a larger tree');
  return Object.freeze({oldKey: before.result, newKey: after.result});
}
