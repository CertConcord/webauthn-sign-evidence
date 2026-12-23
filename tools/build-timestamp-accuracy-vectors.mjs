// Builds vectors/timestamp-accuracy.json: ML-DSA-87 RFC 3161 tokens that state their
// time and accuracy in different forms. They cover the exact bytes of
// operation-evidence.json, or the renewal record of first-token-renewal.json. The keys
// exist only in memory, so a rebuild yields a new test root and new, equally valid
// tokens. An optional argument names another output file.
import {readFileSync, writeFileSync} from 'node:fs';
import {digest, issue, root} from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const renewal = JSON.parse(read('first-token-renewal.json'));
const covered = {
  operation: read('operation-evidence.json'),
  renewalRecord: Buffer.from(renewal.covered.snapshotAndRoot.bytesBase64, 'base64'),
};
const deadlines = {operation: '2026-12-02T00:00:00Z', renewalRecord: renewal.timestampDeadline};

let serial = 0x51;
const token = (genTime, accuracyDerHex, target = 'operation') => ({covered: target,
  ...issue(covered[target], genTime, (serial++).toString(16), accuracyDerHex)});
const accuracy = {
  absent: '',
  empty: '3000',
  oneSecond: '3003020101',
};
const item = (id, result, value, more) => ({id, result, ...more, token: value});
const refused = (id, error, genTime, accuracyDerHex) => ({id, error, token: token(genTime, accuracyDerHex)});

const vector = {
  scope: 'Synthetic ML-DSA-87 RFC 3161 tokens with different forms of genTime and accuracy. A test signer issued them and chose every genTime; no TSA took part. The result states whether the latest creation time is before the deadline for the covered bytes. policyAccuracyMicros is an accuracy that the relying party has configured for the TSA.',
  issuedByTsa: false,
  genTimeIsSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  trustAnchorDerBase64: root.certificate.toString('base64'),
  covered: {
    operation: {source: 'the exact bytes of operation-evidence.json',
      sha512: digest('sha512', covered.operation), deadline: deadlines.operation},
    renewalRecord: {source: 'covered.snapshotAndRoot of first-token-renewal.json',
      sha512: digest('sha512', covered.renewalRecord), deadline: deadlines.renewalRecord},
  },
  cases: [
    item('milliseconds-only', 'before', token('20261201235959.5Z', '3004800201f3')),
    item('all-three-fields', 'before', token('20261201235958.5Z', '300b020101800201f3810203e7')),
    item('empty-accuracy', 'before', token('20261201235959Z', accuracy.empty)),
    item('two-byte-seconds', 'before', token('20261201235639Z', '3004020200c8')),
    item('absent-with-policy-accuracy', 'before', token('20261201235958Z', accuracy.absent),
      {policyAccuracyMicros: 1000000}),
    item('renewal-with-accuracy', 'before',
      token('20261223000000Z', accuracy.oneSecond, 'renewalRecord')),
    item('absent', 'not-before', token('20261201000000Z', accuracy.absent)),
    item('milliseconds-reach-the-deadline', 'not-before',
      token('20261201235959.5Z', '3004800201f4')),
    item('one-microsecond-reaches-the-deadline', 'not-before',
      token('20261201235959.999999Z', '3003810101')),
    item('part-below-one-microsecond', 'not-before',
      token('20261201235958.9999991Z', accuracy.oneSecond)),
    item('policy-accuracy-reaches-the-deadline', 'not-before',
      token('20261201235959Z', accuracy.absent), {policyAccuracyMicros: 1000000}),
    item('policy-does-not-reduce-the-token-accuracy', 'not-before',
      token('20261201235959Z', accuracy.oneSecond), {policyAccuracyMicros: 0}),
    item('renewal-without-accuracy', 'not-before',
      token('20261223000000Z', accuracy.absent, 'renewalRecord')),
  ],
  refused: [
    refused('milliseconds-zero', 'accuracy range', '20261201000000Z', '3003800100'),
    refused('microseconds-1000', 'accuracy range', '20261201000000Z', '3004810203e8'),
    refused('fields-reversed', 'accuracy field order', '20261201000000Z', '3006800101020101'),
    refused('negative-seconds', 'accuracy seconds', '20261201000000Z', '30030201ff'),
    refused('seconds-not-minimal', 'DER minimal integer', '20261201000000Z', '300402020001'),
    refused('fraction-ends-in-zero', 'genTime', '20261201000000.50Z', accuracy.oneSecond),
  ],
};
writeFileSync(process.argv[2] ?? new URL('../vectors/timestamp-accuracy.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n');
