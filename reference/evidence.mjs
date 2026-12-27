import {createHash} from 'node:crypto';
import {ed25519PublicKey, verifyEd25519} from './ed25519-public-key.mjs';

const cosePrefix = Buffer.from('a4010103272006215820', 'hex');
const hex = value => {
  if (typeof value !== 'string' || !/^(?:[a-f0-9]{2})+$/.test(value))
    throw new TypeError('Expected nonempty lowercase octet hex');
  return Buffer.from(value, 'hex');
};

// This deliberately recognizes one synthetic Ed25519 COSE_Key shape, not general CBOR.
export function inspectSyntheticOperation(record, requiredPolicy, verifierFacts = {}) {
  const generation = record.keyGeneration;
  const operation = record.signingOperation;
  if (generation.signingAlgorithm !== 'Ed25519')
    throw new TypeError('Only the synthetic Ed25519 fixture is selected');
  const coseKeyHex = generation.cosePublicKeyHex;
  if (typeof coseKeyHex !== 'string' ||
      coseKeyHex.length !== 2 * (cosePrefix.length + 32))
    throw new TypeError('Unexpected synthetic COSE_Key shape');
  const coseKey = hex(coseKeyHex);
  if (!coseKey.subarray(0, cosePrefix.length).equals(cosePrefix))
    throw new TypeError('Unexpected synthetic COSE_Key shape');
  const key = ed25519PublicKey(coseKey.subarray(cosePrefix.length),
    'synthetic COSE_Key public key');
  const tbs = hex(operation.tbsHex);
  const signatureHex = operation.signatureHex;
  if (typeof signatureHex !== 'string' ||
      !/^(?:[a-f0-9]{2})+$/.test(signatureHex))
    throw new TypeError('Expected nonempty lowercase octet hex');
  // Only a 64-byte signature is decoded, once, for verification and listing.
  const signature = signatureHex.length === 128 ? hex(signatureHex) : null;
  const signatureMathValid = signature !== null && verifyEd25519(tbs, key, signature);
  // The recorded request is evidence, not the verifier's policy authority.
  if (requiredPolicy === null || typeof requiredPolicy !== 'object' ||
      Array.isArray(requiredPolicy))
    throw new TypeError('Verifier policy is required');
  const unmetEvidence = [];
  for (const [required, fact] of [
    ['requireAttestation', 'attestationVerified'],
    ['requireUserPresence', 'userPresenceVerified'],
    ['requireUserVerification', 'userVerificationVerified'],
    ['requireAssociatedWebAuthnResult', 'associatedWebAuthnResultVerified'],
  ]) {
    if (!Object.hasOwn(requiredPolicy, required))
      throw new TypeError(`Verifier policy requires boolean ${required}`);
    const needed = requiredPolicy[required];
    if (typeof needed !== 'boolean')
      throw new TypeError(`Verifier policy requires boolean ${required}`);
    if (needed && verifierFacts[fact] !== true)
      unmetEvidence.push(fact);
  }
  // The sign-extension signature comes from an external authenticator: it is
  // verified only, and a caller with an evaluation time applies the classical
  // deadline to the listed signature.
  const classicalSignatures = Object.freeze(signatureMathValid ? [Object.freeze({
    algorithm: 'ed25519', role: 'sign-extension-operation',
    signatureHash: createHash('sha256').update(signature).digest('hex'),
  })] : []);
  return {signatureMathValid, policySatisfied: unmetEvidence.length === 0,
    unmetEvidence, classicalSignatures};
}
