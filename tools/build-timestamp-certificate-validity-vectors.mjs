// Builds vectors/timestamp-certificate-validity.json: ML-DSA-87 RFC 3161 tokens with a valid
// signature whose time is inside or outside the validity period of the signer certificate
// or of the root. The keys exist only in memory, so a rebuild yields a new test root and
// new, equally valid tokens. An optional argument names another output file.
import {readFileSync, writeFileSync} from 'node:fs';
import {digest, generalizedTime, issue, newRoot, newSigner, root, utcTime}
  from './synthetic-timestamp.mjs';

const read = name => readFileSync(new URL('../vectors/' + name, import.meta.url));
const load = name => JSON.parse(read(name));
const recorded = (file, name) => [`covered.${name} of ${file}`,
  Buffer.from(load(file).covered[name].bytesBase64, 'base64')];
const covered = {
  operation: ['the exact bytes of operation-evidence.json', read('operation-evidence.json')],
  snapshotAndRoot: recorded('first-token-renewal.json', 'snapshotAndRoot'),
  snapshotRootAndJwsKey: recorded('first-token-renewal.json', 'snapshotRootAndJwsKey'),
  bothCheckpoints: recorded('log-checkpoint-coverage.json', 'bothCheckpoints'),
};

const start = utcTime('261130000000Z');
const wide = [start, utcTime('271201000000Z')];
const short = [utcTime('261201120000Z'), utcTime('261201180000Z')];
const until2060 = [start, generalizedTime('20600101000000Z')];
const periods = {
  short: {signer: short, root: wide},
  'short-root': {signer: wide, root: short},
  generalized: {signer: [start, generalizedTime('20500101000000Z')], root: until2060},
  'utc-2049': {signer: [start, utcTime('491231235959Z')], root: until2060},
  'from-the-deadline': {signer: [utcTime('261202000000Z'), utcTime('271201000000Z')], root: wide},
};
// The certificates of one name differ from the others in the serial number and the validity.
const certificates = Object.fromEntries(Object.entries(periods).map(([name, period], index) =>
  [name, {signer: newSigner({validity: period.signer, serial: (0x21 + index).toString(16)}),
    root: newRoot({key: root.key, validity: period.root, serial: (0x31 + index).toString(16)})}]));
const shown = node => node.subarray(2).toString('ascii');

let serial = 0x100;
const oneSecond = '3003020101';
const token = (name, genTime, target = 'operation', accuracy = oneSecond) => ({covered: target,
  ...issue(covered[target][1], genTime, (serial++).toString(16).padStart(4, '0'), accuracy,
    {signer: certificates[name].signer})});

const DEADLINE = '2026-12-02T00:00:00Z';
const LATE = '2060-01-01T00:00:00Z';
const OUTSIDE = 'outside-the-validity-period';
const item = (id, name, genTime, expected, {deadline = DEADLINE, accuracy, policy} = {}) =>
  ({id, certificates: name, deadline, ...(policy && {policyAccuracyMicros: policy}), expected,
    token: token(name, genTime, 'operation', accuracy)});
const other = (id, name, genTime, target, withinValidity) =>
  ({id, certificates: name, withinValidity, token: token(name, genTime, target)});
const late = {deadline: LATE};

const vector = {
  scope: 'Synthetic ML-DSA-87 RFC 3161 tokens under certificates with different validity periods. Each token and certificate has a valid signature. A test signer issued them and chose every genTime; no TSA took part. That a token must be from the validity period of its certificates is a rule of this component.',
  issuedByTsa: false,
  genTimeIsSynthetic: true,
  tokensGeneratedOn: new Date().toISOString().slice(0, 10),
  covered: Object.fromEntries(Object.entries(covered).map(([name, [source, bytes]]) =>
    [name, {source, sha512: digest('sha512', bytes)}])),
  certificates: Object.fromEntries(Object.entries(certificates).map(([name, value]) =>
    [name, {signerValidity: periods[name].signer.map(shown), rootValidity: periods[name].root.map(shown),
      rootDerBase64: value.root.certificate.toString('base64')}])),
  cases: [
    item('at-not-before', 'short', '20261201120000Z', 'counts'),
    item('one-microsecond-before-not-before', 'short', '20261201115959.999999Z', OUTSIDE),
    item('latest-time-at-not-after', 'short', '20261201175959Z', 'counts'),
    item('one-microsecond-after-not-after', 'short', '20261201175959Z', OUTSIDE,
      {accuracy: '3006020101810101'}),
    item('accuracy-passes-not-after', 'short', '20261201175959.5Z', OUTSIDE),
    item('at-not-after-with-empty-accuracy', 'short', '20261201180000Z', 'counts',
      {accuracy: '3000'}),
    item('policy-accuracy-reaches-not-after', 'short', '20261201175959Z', 'counts',
      {accuracy: '', policy: 1000000}),
    item('policy-accuracy-passes-not-after', 'short', '20261201175959Z', OUTSIDE,
      {accuracy: '', policy: 1000001}),
    item('only-the-signer-not-yet-valid', 'short', '20261201110000Z', OUTSIDE),
    item('only-the-signer-expired', 'short', '20261201190000Z', OUTSIDE),
    item('only-the-root-not-yet-valid', 'short-root', '20261201110000Z', OUTSIDE),
    item('only-the-root-expired', 'short-root', '20261201190000Z', OUTSIDE),
    item('within-the-short-root', 'short-root', '20261201150000Z', 'counts'),
    item('generalized-time-at-the-end', 'generalized', '20491231235959Z', 'counts', late),
    item('generalized-time-past-the-end', 'generalized', '20500101000000Z', OUTSIDE, late),
    item('utc-time-at-the-end-of-2049', 'utc-2049', '20491231235958Z', 'counts', late),
    item('utc-time-past-the-end-of-2049', 'utc-2049', '20491231235959Z', OUTSIDE, late),
    item('certificate-from-the-deadline', 'from-the-deadline', '20261201000000Z', OUTSIDE),
    item('within-the-validity-at-the-deadline', 'generalized', '20261201235959Z',
      'not-before-the-deadline'),
  ],
  otherTokens: [
    // The RSA root of the first token ends at 01:33:17 and its TSA certificate at 01:33:33.
    other('renewal-before-root-end', 'utc-2049', '20361124013315Z', 'snapshotAndRoot', true),
    other('renewal-at-root-end', 'utc-2049', '20361124013316Z', 'snapshotAndRoot', true),
    other('renewal-between-the-ends', 'utc-2049', '20361124013331Z', 'snapshotAndRoot', true),
    other('renewal-at-certificate-end', 'utc-2049', '20361124013332Z', 'snapshotAndRoot', true),
    other('renewal-with-jws-key', 'from-the-deadline', '20261201000000Z', 'snapshotRootAndJwsKey', false),
    other('checkpoints-from-the-deadline', 'from-the-deadline', '20261201000000Z', 'bothCheckpoints', false),
  ],
};
writeFileSync(process.argv[2] ?? new URL('../vectors/timestamp-certificate-validity.json', import.meta.url),
  JSON.stringify(vector, null, 2) + '\n');
