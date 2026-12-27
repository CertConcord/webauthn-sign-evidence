import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {restoreSyntheticLogProofArtifact, verifySyntheticTiledLogProof} from './log-proof.mjs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url), 'utf8'));
const vector = load('log-proof-artifact-forms.json');
const stored = Buffer.from(load(vector.proofVector).proofArtifactBase64, 'base64');
const jws = Buffer.from(load('optional-jws.json').compactAscii, 'ascii');
const {origin, keyName, keyIdHex, publicKeyRawHex, previousCheckpointBase64} = load('log-test-policy.json');
const policy = {signatureScheme: 'ed25519-external', origin, keyName, keyIdHex, publicKeyRawHex,
  previousCheckpointNoteBytes: Buffer.from(previousCheckpointBase64, 'base64')};
// The first three are errors of the reader of the artifact, the others of the verification.
const reading = {
  'artifact-form': /^Noncanonical synthetic log proof artifact$/,
  'artifact-base64': /^(?:checkpoint|entry bundle|level-zero tile) must be canonical base64$/,
  'artifact-path': /^(?:inclusion|consistency) node 0 must be a 32-byte lowercase hex hash$/,
};
const verifying = {
  'note-end': /^Malformed signed note$/,
  'invalid-signature': /^Invalid trusted checkpoint signature$/,
  'entry-index': /^Log entry index is outside the signed tree$/,
  entry: /^Logged entry differs from the complete JWS digest entry$/,
  tile: /^Entry bundle and level-zero tile disagree$/,
  'inclusion-path': /^Inclusion path does not reach signed checkpoint root$/,
  'consistency-path': /^Checkpoint consistency proof failed$/,
};

// The stored JSON with the text of the case at its place and texts around it.
function artifact({at, value, before = '', after = ''}) {
  let text = stored.toString('utf8');
  if (at !== undefined) {
    const copy = JSON.parse(text);
    at.slice(0, -1).reduce((node, name) => node[name], copy)[at.at(-1)] = 'the place of the change';
    const parts = JSON.stringify(copy).split('"the place of the change"');
    assert.equal(parts.length, 2);
    text = parts.join(value);
  }
  return Buffer.from(before + text + after, 'utf8');
}

test('each stored proof gives the recorded result', async context => {
  assert.deepEqual(Object.keys({...reading, ...verifying}).sort(), Object.keys(vector.rules).sort());
  for (const item of vector.cases)
    await context.test(item.id, () => {
      const bytes = artifact(item);
      assert.equal(bytes.equals(stored), item.expected === 'verified');
      if (Object.hasOwn(reading, item.expected)) {
        assert.throws(() => restoreSyntheticLogProofArtifact(bytes),
          {name: 'TypeError', message: reading[item.expected]});
        return;
      }
      const verify = () => verifySyntheticTiledLogProof(jws, restoreSyntheticLogProofArtifact(bytes), policy);
      if (item.expected === 'verified') assert.equal(verify().index, 2);
      else {
        restoreSyntheticLogProofArtifact(bytes);
        assert.throws(verify, {name: 'TypeError', message: verifying[item.expected]});
      }
    });
});
