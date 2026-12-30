// The decision on the JWS signature, for the tests and for the modules that need it.
import {readCoveredRecord, readRenewalRecord} from './covered-record.mjs';
import {ed25519SpkiPublicKey, verifyEd25519} from './ed25519-public-key.mjs';
import {restoreSyntheticOuterEvidence} from './outer-evidence.mjs';
import {byteView} from './native-bytes.mjs';
import {isValidationTime, tokenChain, withRecord} from './token-chain.mjs';

// Base64url without padding has one text for each byte string; Node.js also decodes others.
function base64url(text) {
  const bytes = Buffer.from(text, 'base64url');
  if (bytes.toString('base64url') !== text) throw new TypeError('Not the base64url text of the bytes');
  return bytes;
}

// Reads a compact JWS whose protected header has the one member alg with the value EdDSA. This is
// narrower than RFC 7515. The signing input is the received text, so white space in the header stays.
export function readJws(bytes) {
  const parts = byteView(bytes).toString('latin1').split('.');
  if (parts.length !== 3) throw new TypeError('A compact JWS has three parts');
  const [header, , signature] = parts.map(base64url);
  const {alg, ...others} = readCoveredRecord(header);
  if (alg !== 'EdDSA' || Object.keys(others).length !== 0 || signature.length !== 64)
    throw new TypeError('Not a JWS that this reader reads');
  return {signingInput: Buffer.from(parts[0] + '.' + parts[1], 'latin1'), signature};
}

// The caller holds the public key; it takes none from the evidence.
function verifies({signingInput, signature}, spki) {
  let key;
  try {
    key = ed25519SpkiPublicKey(spki, 'JWS key');
  } catch {
    return false;
  }
  return verifyEd25519(signingInput, key, signature);
}

// Reads the snapshot, root and JWS key from covered bytes; other bytes hold none of them.
export function renewalContents(input, snapshot) {
  const bytes = byteView(input);
  if (bytes.equals(snapshot)) return {snapshot: bytes};
  try {
    return readRenewalRecord(bytes);
  } catch {
    return {};
  }
}

// Example caller with a validation time for the Ed25519 signature of the JWS in the outer snapshot
// that the caller holds, under the public key that it holds. A token shows that bytes existed and
// not that a signature in them is valid, so the caller verifies the signature first. The signature
// has no time of its own, so without evidence it never counts. The caller reads neither the RSA
// token nor its certificates.
export function jwsSignatureAt({snapshot, jwsKey, evidence, validationTime, revocations, deadline}) {
  if (!isValidationTime(validationTime)) return 'validation-time-form';
  let jws;
  try {
    jws = readJws(Buffer.from(restoreSyntheticOuterEvidence(snapshot).compactJwsBytes()));
  } catch {
    return 'jws-not-read';
  }
  if (!verifies(jws, jwsKey)) return 'jws-not-verified';
  if (evidence === undefined) return 'no-coverage';
  const record = evidence.record;  // Read once, so that the record checked here is the one that the chain covers.
  const held = renewalContents(record, snapshot);
  if (!held.snapshot?.equals(snapshot)) return 'snapshot-not-covered';
  if (!held.jwsKey?.equals(jwsKey)) return 'jws-key-not-covered';
  return tokenChain({...withRecord(evidence, record), validationTime, revocations, deadline}).result;
}
