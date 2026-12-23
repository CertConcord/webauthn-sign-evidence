// Builds vectors/timestamp-coverage.json over the exact bytes of
// vectors/operation-evidence.json. Keys are generated in memory and discarded,
// so a rebuild yields new test roots and new, equally valid tokens. An optional
// argument names another output file.
import {readFileSync, writeFileSync} from 'node:fs';
import {digest, hex, issue, newRoot, request, root} from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));

const snapshot = read('operation-evidence.json');
const signatureHex = JSON.parse(snapshot).signingOperation.signatureHex;
const otherSignatureHex = JSON.parse(read('optional-jws.json')).signatureHex;
const otherSnapshot = Buffer.from(snapshot.toString('utf8')
  .replace(signatureHex, otherSignatureHex), 'utf8');
const vector = {
  scope: 'Synthetic ML-DSA-87 RFC 3161 tokens over the exact bytes of operation-evidence.json. The test roots, signer and every genTime are chosen for the test; no TSA issued these tokens.',
  snapshot: {
    path: 'vectors/operation-evidence.json',
    bytes: snapshot.length,
    sha512: digest('sha512', snapshot),
    signatureHash: digest('sha256', hex(signatureHex)),
    firstCommit: '23192ec',
    firstCommittedAt: '2026-11-26T21:07:28Z',
  },
  otherSnapshot: {
    derivation: 'operation-evidence.json with signingOperation.signatureHex replaced by signatureHex of optional-jws.json',
    bytes: otherSnapshot.length,
    sha512: digest('sha512', otherSnapshot),
    signatureHash: digest('sha256', hex(otherSignatureHex)),
  },
  classicalDeadline: '2026-12-02T00:00:00Z',
  genTimeIsSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  trustAnchorDerBase64: root.certificate.toString('base64'),
  unrelatedAnchorDerBase64: newRoot().certificate.toString('base64'),
  requestDerBase64: request(snapshot).toString('base64'),
  otherRequestDerBase64: request(otherSnapshot).toString('base64'),
  tokens: {
    beforeDeadline: issue(snapshot, '20261201000000Z', '11'),
    atDeadline: issue(snapshot, '20261201235959Z', '12'),
    afterDeadline: issue(snapshot, '20261202000000Z', '13'),
    otherSignature: issue(otherSnapshot, '20261201000000Z', '14'),
  },
};
writeFileSync(process.argv[2] ??
  new URL('../vectors/timestamp-coverage.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n');
