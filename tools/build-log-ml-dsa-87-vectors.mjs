// Builds vectors/log-ml-dsa-87-checkpoint.json from the five-entry tree in
// vectors/log-proof.json. Both test keys come from published seed labels, so
// their private keys are public: the signatures are test fixtures only.
// ML-DSA-87 signing is hedged, so a rebuild yields new, equally valid signatures.
import {createHash, createPrivateKey, createPublicKey, sign} from 'node:crypto';
import {readFileSync, writeFileSync} from 'node:fs';
import {MLDSA87_PRIVATE_SIGNATURE_TYPE_HEX, mlDsa87SignedNoteKeyId} from
  '../reference/log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const logVector = load('log-proof.json');
const policyVector = load('log-test-policy.json');
const sha256 = value => createHash('sha256').update(value).digest();
const origin = 'example.invalid/certconcord-synthetic-ml-dsa-log';
const mlDsaSeedLabel = 'CertConcord ML-DSA-87 synthetic log checkpoint v1';
const ed25519SeedLabel = 'CertConcord Ed25519 key under an ML-DSA-87 log policy v1';
const spkiPrefix = Buffer.from('30820a32300b060960864801650304031303820a2100', 'hex');
const at = 1796000000;
const previousTimestamp = 1795990000;
const currentTimestamp = 1795999000;

const mlDsaKey = createPrivateKey({key: Buffer.concat([
  Buffer.from('3034020100300b060960864801650304031304228020', 'hex'),
  sha256(Buffer.from(mlDsaSeedLabel, 'utf8'))]), format: 'der', type: 'pkcs8'});
const spki = createPublicKey(mlDsaKey).export({type: 'spki', format: 'der'});
if (!spki.subarray(0, spkiPrefix.length).equals(spkiPrefix)) throw new Error('SPKI prefix');
const raw = spki.subarray(spkiPrefix.length);
const keyId = mlDsa87SignedNoteKeyId(origin, raw);
const edKey = createPrivateKey({key: Buffer.concat([
  Buffer.from('302e020100300506032b657004220420', 'hex'),
  sha256(Buffer.from(ed25519SeedLabel, 'utf8'))]), format: 'der', type: 'pkcs8'});

function body(note, newOrigin) {
  const lines = Buffer.from(note, 'base64').toString('utf8').split('\n');
  return {size: BigInt(lines[1]), rootBase64: lines[2],
    text: `${newOrigin}\n${lines[1]}\n${lines[2]}\n`};
}

function opaque(value) {
  const bytes = Buffer.from(value, 'utf8');
  return Buffer.concat([Buffer.from([bytes.length]), bytes]);
}

function u64(value) {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes;
}

function mlDsaLine(tree, timestamp) {
  const message = Buffer.concat([Buffer.from('subtree/v1\n\0', 'ascii'), opaque(origin),
    u64(timestamp), opaque(origin), u64(0), u64(tree.size),
    Buffer.from(tree.rootBase64, 'base64')]);
  const signature = sign(null, message, mlDsaKey);
  return `— ${origin} ${Buffer.concat([keyId, u64(timestamp), signature]).toString('base64')}\n`;
}

const note = (text, ...lines) => Buffer.from(`${text}\n${lines.join('')}`, 'utf8').toString('base64');
const previous = body(policyVector.previousCheckpointBase64, origin);
const current = body(logVector.proof.checkpointNoteBase64, origin);
const edPublic = createPublicKey(edKey).export({type: 'spki', format: 'der'}).subarray(12);
const edKeyId = sha256(Buffer.concat([Buffer.from(origin, 'utf8'), Buffer.from([0x0a, 0x01]),
  edPublic])).subarray(0, 4);
const edSignature = sign(null, Buffer.from(current.text, 'utf8'), edKey);

const vector = {
  scope: 'Synthetic ML-DSA-87 checkpoints of a self-operated log over the five-entry tree of log-proof.json. Both keys derive from the published seed labels below, so their private keys are public and every signature here is a test fixture without signer authenticity.',
  sources: {
    checkpoint: 'https://raw.githubusercontent.com/C2SP/C2SP/a29318317776ae8a0e65ff45cfe450fd935a1aca/tlog-checkpoint.md',
    cosignature: 'https://raw.githubusercontent.com/C2SP/C2SP/a29318317776ae8a0e65ff45cfe450fd935a1aca/tlog-cosignature.md',
    signedNote: 'https://raw.githubusercontent.com/C2SP/C2SP/a29318317776ae8a0e65ff45cfe450fd935a1aca/signed-note.md',
  },
  mlDsa87SeedLabel: mlDsaSeedLabel,
  ed25519SeedLabel,
  privateKeysPublic: true,
  origin,
  keyName: origin,
  signatureTypeHex: MLDSA87_PRIVATE_SIGNATURE_TYPE_HEX,
  publicKeyRawHex: raw.toString('hex'),
  publicKeyRawSha256: sha256(raw).toString('hex'),
  keyIdHex: keyId.toString('hex'),
  at,
  maxFutureSkewDefault: 30,
  previousTimestamp: String(previousTimestamp),
  currentTimestamp: String(currentTimestamp),
  previousCheckpointBase64: note(previous.text, mlDsaLine(previous, previousTimestamp)),
  currentCheckpointBase64: note(current.text, mlDsaLine(current, currentTimestamp)),
  edgeFutureCheckpointBase64: note(current.text, mlDsaLine(current, at + 30)),
  futureCheckpointBase64: note(current.text, mlDsaLine(current, at + 31)),
  zeroTimestampCheckpointBase64: note(current.text, mlDsaLine(current, 0)),
  ed25519OnlyCheckpointBase64: note(current.text,
    `— ${origin} ${Buffer.concat([edKeyId, edSignature]).toString('base64')}\n`),
  ed25519PublicKeyRawHex: edPublic.toString('hex'),
  tlogKeyIdCrossCheck: {
    source: 'CertConcord/tlog-cosignature-ml-dsa@68146b7f6db707a4fb04bc2e7fd0d42cc78709bd vectors/c2sp-key-id.json (blob 4657f24bd3a180da399b606c7846119287fe29fd)',
    name: 'witness.example/mixed',
    verifierKey: null,
    keyIdHex: 'b17d2cf0',
  },
};
const tlogVector = JSON.parse(readFileSync(process.argv[2], 'utf8'));
vector.tlogKeyIdCrossCheck.verifierKey = tlogVector.mlDsa87.verifierKey;
if (tlogVector.mlDsa87.keyIDHex !== 'b17d2cf0' ||
    tlogVector.mlDsa87.signatureTypeHex !== MLDSA87_PRIVATE_SIGNATURE_TYPE_HEX)
  throw new Error('Tlog cross-check vector differs');
writeFileSync(new URL('../vectors/log-ml-dsa-87-checkpoint.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n');
