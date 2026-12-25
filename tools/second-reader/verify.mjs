// Verifies signatures for the second reader: one JSON request on each input line, one
// result on each output line. It applies no rule of this component. A key that Node.js cannot
// read verifies nothing, and the next request is answered as usual.
import {createPublicKey, verify} from 'node:crypto';
import {createInterface} from 'node:readline';

const spkiPrefix = {
  'ml-dsa-87': '30820a32300b060960864801650304031303820a2100',
  ed25519: '302a300506032b6570032100',
};
for await (const line of createInterface({input: process.stdin})) {
  const {algorithm, keyHex, messageHex, signatureHex} = JSON.parse(line);
  let key;
  try {
    key = createPublicKey({key: Buffer.from(spkiPrefix[algorithm] + keyHex, 'hex'),
      format: 'der', type: 'spki'});
  } catch {}
  console.log(key !== undefined &&
    verify(null, Buffer.from(messageHex, 'hex'), key, Buffer.from(signatureHex, 'hex')));
}
