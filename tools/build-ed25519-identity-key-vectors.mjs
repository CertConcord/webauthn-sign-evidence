// Builds vectors/ed25519-identity-key.json: a public key that is the identity, with R = B and S = 1,
// at each place where a caller verifies an Ed25519 signature. Only the check of the key refuses it.
// The file holds parameters and no signature. A rebuild yields the same bytes. An optional argument
// names another output file.
import {readFileSync, writeFileSync} from 'node:fs';

const boundary = JSON.parse(readFileSync(new URL('../vectors/ed25519-public-key-boundary.json', import.meta.url)));
const notCanonical = 'is not a canonical Ed25519 point';
const reasons = {'identity': 'has small order', 'identity-with-y-equal-to-p-plus-1': notCanonical,
  'identity-with-the-sign-bit': notCanonical};
const results = {jws: () => 'jws-not-verified', operation: reason => `synthetic COSE_Key public key ${reason}`,
  checkpoints: reason => `trusted log public key ${reason}`};
const cases = Object.entries(results).flatMap(([place, expected]) =>
  Object.entries(reasons).map(([key, reason], index) => ({id: `${place}-${key}`, place,
    publicKeyHex: boundary.anyInputSignature.identityEncodingsHex[index], expected: expected(reason)})));

writeFileSync(process.argv[2] ?? new URL('../vectors/ed25519-identity-key.json', import.meta.url),
  JSON.stringify({
    scope: 'Synthetic public keys that only the check of the key refuses. R is the base point and S is 1, so the equation holds for every message under the identity, and nobody needs a private key for it. These signatures stand for no signer, authenticator or log. The file holds no signature.',
    verification: 'https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.7',
    rScalar: 1, s: 1, cases,
  }, null, 2) + '\n');
