// Builds vectors/ed25519-signature-equation.json: which Ed25519 signatures the component accepts for
// an operation record and for the checkpoints of a log. The file holds the parameters of each case
// and no signature. A rebuild yields the same bytes. An optional argument names another output file.
import {readFileSync, writeFileSync} from 'node:fs';
import {equationsOf, publicKeyOf, signatureOf, torsionGeneratorHex} from './synthetic-ed25519.mjs';

const read = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url)));
const p = 2n ** 255n - 19n;
const octets = value => Buffer.from(value.toString(16).padStart(64, '0'), 'hex').reverse();
const resultsOf = (parameters, message) =>
  equationsOf(message, publicKeyOf(parameters.keyTorsion), signatureOf(parameters, message));
const isText = (results, wanted) => JSON.stringify(Object.values(results)) === JSON.stringify(wanted);

// Takes the first message `case n` with the wanted results of the three equations.
const cases = [];
function add(id, parameters, wanted, expected) {
  for (let count = 0; count < 4096; count++) {
    const message = `case ${count}`, equations = resultsOf(parameters, Buffer.from(message));
    if (!isText(equations, wanted)) continue;
    const {keyTorsion, rScalar, rTorsion, rEncodingHex, change} = parameters;
    cases.push({id, keyTorsion, rScalar, rTorsion, rEncodingHex, message, change, equations, expected});
    return;
  }
  throw new Error(`${id}: no message gives these results`);
}
const ALL = [true, true, true], COFACTOR = [false, false, true], NONE = [false, false, false];
const orders = [1, 2, 4], small = [1, 2, 3, 4, 5, 6, 7];
const ordinary = {keyTorsion: 0, rScalar: 2, rTorsion: 0};

add('ordinary-key-and-r', ordinary, ALL, true);
add('ordinary-key-and-identity-r', {...ordinary, rScalar: 0}, ALL, false);
for (const rTorsion of small)
  add(`ordinary-key-and-small-order-r-${rTorsion}`, {keyTorsion: 0, rScalar: 0, rTorsion}, COFACTOR, false);
for (const rTorsion of orders)
  add(`ordinary-key-and-mixed-order-r-${rTorsion}`, {...ordinary, rTorsion}, COFACTOR, false);
for (const rTorsion of small)
  add(`mixed-order-key-and-small-order-r-${rTorsion}`, {keyTorsion: 1, rScalar: 0, rTorsion}, ALL, false);
for (const keyTorsion of orders)
  add(`mixed-order-key-${keyTorsion}-without-the-cofactor`, {...ordinary, keyTorsion}, ALL, true);
for (const keyTorsion of orders)
  add(`mixed-order-key-${keyTorsion}-only-with-the-cofactor`, {...ordinary, keyTorsion}, COFACTOR, false);
for (const keyTorsion of orders)
  add(`mixed-order-key-and-r-${keyTorsion}`, {...ordinary, keyTorsion, rTorsion: keyTorsion}, ALL, true);
add('only-with-k-reduced', {...ordinary, keyTorsion: 1}, [true, false, true], true);
add('only-with-k-not-reduced', {...ordinary, keyTorsion: 1}, [false, true, true], false);
for (const change of ['s-plus-one', 's-plus-l', 'another-message'])
  add(change, {...ordinary, change}, NONE, false);
for (const [id, value] of [['r-y-equal-to-p', p], ['r-identity-with-y-equal-to-p-plus-1', p + 1n],
  ['r-identity-with-the-sign-bit', 1n | 1n << 255n], ['r-off-the-curve', 2n]])
  add(id, {keyTorsion: 0, rScalar: 0, rEncodingHex: octets(value).toString('hex')}, NONE, false);

// The texts of the two stored checkpoints, signed under another key.
const signedText = base64 => {
  const note = Buffer.from(base64, 'base64').toString('utf8');
  return Buffer.from(note.slice(0, note.lastIndexOf('\n\n') + 1), 'utf8');
};
const texts = {current: signedText(read('log-proof.json').proof.checkpointNoteBase64),
  previous: signedText(read('log-test-policy.json').previousCheckpointBase64)};
const usual = {rScalar: 2, rTorsion: 0}, identity = {rScalar: 0, rTorsion: 0};
// The first scalar of R with which the equation without the cofactor holds.
function scalarFor(keyTorsion, rTorsion, text) {
  for (let rScalar = 2; rScalar < 4096; rScalar++)
    if (isText(resultsOf({keyTorsion, rScalar, rTorsion}, text), ALL)) return {rScalar, rTorsion};
  throw new Error('no scalar meets the equation');
}
const refused = 'Invalid trusted checkpoint signature';
const checkpoints = [
  {id: 'ordinary-key-and-r', keyTorsion: 0, current: usual, previous: usual, expected: 'verified'},
  {id: 'identity-r-in-the-current-checkpoint', keyTorsion: 0, current: identity, previous: usual, expected: refused},
  {id: 'identity-r-in-the-previous-checkpoint', keyTorsion: 0, current: usual, previous: identity, expected: refused},
  {id: 'mixed-order-r-only-with-the-cofactor', keyTorsion: 0, current: {rScalar: 2, rTorsion: 1}, previous: usual,
    expected: refused},
  {id: 'mixed-order-key-and-r', keyTorsion: 1, current: scalarFor(1, 1, texts.current),
    previous: scalarFor(1, 1, texts.previous), expected: 'verified'},
];

writeFileSync(process.argv[2] ?? new URL('../vectors/ed25519-signature-equation.json', import.meta.url),
  JSON.stringify({
    scope: 'Parameters of synthetic Ed25519 signatures for the two signature checks of this repository. The private scalar is the public number 1, so these signatures stand for no signer, authenticator or log. The file holds no signature.',
    verification: 'https://www.rfc-editor.org/rfc/rfc8032.html#section-5.1.7',
    privateScalar: 1, torsionGeneratorHex, cases, checkpoints,
  }, null, 2) + '\n');
