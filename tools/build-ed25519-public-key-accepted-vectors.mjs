// Builds vectors/ed25519-public-key-accepted.json: Ed25519 public keys that the key check
// accepts and that a simplified check can refuse. The prime p is 2^255 - 19 and L is the
// prime order of the base point (RFC 8032 section 5.1). The keys are points of the curve
// chosen for their encoding or order; there is no private key and no signature. An optional
// argument names another output file.
import {writeFileSync} from 'node:fs';

const vector = {
  scope: 'Synthetic Ed25519 public keys for the key check in this repository. No private key or signature belongs to them, and no authenticator or log uses them.',
  decoding: 'https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.3',
  orders: {
    prime: 'The order of the point is L.',
    mixed: 'The order of the point is 2, 4 or 8 times L.',
  },
  keys: [
    ['prime-order-with-y-in-the-first-two-and-the-last-byte-ef0f', 'ef0f' + '00'.repeat(29) + '7f', 'prime'],
    ['prime-order-with-y-in-the-first-two-and-the-last-byte-ff15', 'ff15' + '00'.repeat(29) + '7f', 'prime'],
    ['mixed-order-with-y-in-the-first-two-and-the-last-byte-ef01', 'ef01' + '00'.repeat(29) + '7f', 'mixed'],
    ['mixed-order-with-y-in-the-first-two-and-the-last-byte-f901', 'f901' + '00'.repeat(29) + '7f', 'mixed'],
    ['mixed-order-73e4', '73e401b94b4ecf548a81b6ee8a3459dc88ed812fe9281779d62af1c8d81ed417', 'mixed'],
    ['mixed-order-c936', 'c93611524daa7f285c88a2f53bb9b098eb92d09519eeadc40f7cf7d5eea59811', 'mixed'],
    ['mixed-order-with-y-equal-to-p-minus-10', 'e3' + 'ff'.repeat(30) + '7f', 'mixed'],
  ].map(([id, publicKeyHex, order]) => ({id, publicKeyHex, order, expected: 'read'})),
};
writeFileSync(process.argv[2] ?? new URL('../vectors/ed25519-public-key-accepted.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n');
