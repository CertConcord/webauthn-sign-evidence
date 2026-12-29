// Builds vectors/validation-time-forms.json: validation times in several forms for each example caller, and
// facts about a revoked certificate whose times have a wrong form. The evidence of each caller is that of a case
// of an earlier vector that counts, at the time of that case, and nothing of its tokens is copied. expected is
// written from the rule and not taken from a run. No key and no signature is made, and a rebuild yields the same
// bytes. Each case is one line. An optional argument names another output file.
import {readFileSync, writeFileSync} from 'node:fs';

const load = name => JSON.parse(readFileSync(new URL('../vectors/' + name, import.meta.url)));
const named = (list, wanted) => list.find(({id}) => id === wanted);
const timed = load('classical-evidence-at-a-validation-time.json');
const chain = named(load('timestamp-certificate-revoked.json').chains, 'no-facts');
const rsa = named(timed.firstToken, 'renewed');
const operation = named(load('operation-record-content.json').cases, 'stored-record');
const checkpoints = named(timed.checkpoints, 'one-chain-for-each');
const jws = named(load('jws-verification.json').cases, 'original');
const keyEnd = named(load('log-time-after-key-end.json').cases, 'checkpoint-covered');

const WRONG = 'validation-time-form', LAST = 'before-the-last-token', REVOKED = '2027-01-01T00:00:00Z';
// time and evidence are those of the earlier case, inputs the further ones of the caller, and early is its result
// in the year 0000.
const callers = {
  'token-chain': {time: chain.validationTime, evidence: chain.evidence, early: LAST},
  'rsa-token': {time: rsa.validationTime, evidence: rsa.evidence, early: 'before-the-first-token'},
  'operation-signature': {time: operation.validationTime, evidence: operation.evidence, early: LAST},
  'checkpoint-signature': {time: checkpoints.validationTime, evidence: checkpoints.previous,
    inputs: {signature: 'previous'}, early: LAST},
  'jws-signature': {time: jws.validationTime, evidence: jws.evidence,
    inputs: {snapshot: jws.snapshot, key: jws.key}, early: LAST},
  'log-key-end': {time: keyEnd.validationTime, evidence: keyEnd.evidence,
    inputs: {proof: keyEnd.proof, timeSource: keyEnd.timeSource}},
};

const arabicIndic = digits => [...digits].map(digit => String.fromCharCode(0x660 + Number(digit))).join('');
const HOUR = 3600000, shifted = (time, hours) => new Date(Date.parse(time) + hours * HOUR).toISOString();
const noZone = time => time.slice(0, -1);
// Each form of a validation time, made from the time of the earlier case.
const forms = {
  'stated': time => time,
  'year-0000': () => '0000-01-01T00:00:00Z',
  'fraction-zero': time => noZone(time) + '.000Z',
  'fraction-half': time => noZone(time) + '.5Z',
  'one-microsecond': time => noZone(time) + '.000001Z',
  'offset-zero': time => noZone(time) + '+00:00',
  'offset-eight-hours': time => shifted(time, 8).slice(0, 19) + '+08:00',
  'no-zone': noZone,
  'date-only': time => time.slice(0, 10),
  'space-for-t': time => time.slice(0, 10) + ' ' + time.slice(11),
  'lower-case-z': time => noZone(time) + 'z',
  'lower-case-t': time => time.slice(0, 10) + 't' + time.slice(11),
  'hour-24': time => shifted(time, -24).slice(0, 10) + 'T24:00:00Z',
  'no-such-day': time => time.slice(0, 4) + '-02-30T00:00:00Z',
  'leap-day-of-a-leap-year': () => '2028-02-29T00:00:00Z',
  'leap-day-of-another-year': () => '2027-02-29T00:00:00Z',
  'leap-second': time => time.slice(0, 4) + '-06-30T23:59:60Z',
  'one-digit-fields': time => time.slice(0, 4) + '-9-1T0:0:0Z',
  'expanded-year': time => '+00' + time,
  'five-digit-year': time => '1' + time,
  'non-ascii-digits': time => arabicIndic(time.slice(0, 4)) + time.slice(4),
  'space-before': time => ' ' + time,
  'space-after': time => time + ' ',
  'line-end-after': time => time + '\n',
  'english-date': time => 'Sep 1, ' + time.slice(0, 4),
  'empty': () => '',
  'text-2027': () => '2027',
  'number-2027': () => 2027,
  'null': () => null,
  'true': () => true,
  'list': time => [time],
  'absent': () => undefined,
  'wrong-facts-too': noZone,
  'no-evidence-too': noZone,
  'no-end-of-trust': noZone,
};
const EVERY = Object.keys(forms).filter(form => !['no-evidence-too', 'no-end-of-trust'].includes(form));
const FEW = ['stated', 'year-0000', 'no-zone', 'no-such-day', 'fraction-half', 'number-2027', 'null', 'absent',
  'no-evidence-too'];
const formsOf = caller => caller === 'token-chain' ? EVERY : caller !== 'log-key-end' ? FEW :
  [...FEW.filter(form => form !== 'year-0000'), 'no-end-of-trust'];

// The rule: stated is the time of a case that counts, and year-0000 and the leap day of 2028 have the form too.
// The certificates of the token are valid on that day. Without a time the caller for a log key that has ended
// keeps its own rule.
function expectedOf(caller, form) {
  if (form === 'stated' || form === 'leap-day-of-a-leap-year') return 'counts';
  if (form === 'year-0000') return callers[caller].early;
  return form === 'absent' && caller === 'log-key-end' ? 'no-validation-time' : WRONG;
}

const cases = [];
for (const [caller, {time, evidence, inputs}] of Object.entries(callers)) for (const form of formsOf(caller)) {
  const item = {id: `${caller}-${form}`, caller, validationTime: forms[form](time), ...inputs,
    evidence: form === 'no-evidence-too' ? undefined : evidence};
  if (form === 'wrong-facts-too') item.revocations = [{certificate: 'first', revokedAt: REVOKED, reason: 7}];
  if (form === 'no-end-of-trust') {
    const {trustedUntil: _, ...source} = item.timeSource;
    item.timeSource = source;
  }
  cases.push({...item, expected: expectedOf(caller, form)});
}

// A time of a fact has the same form, and a wrong one makes the facts wrong.
const facts = Object.entries({
  'revoked-at-fraction-zero': {revokedAt: '2027-01-01T00:00:00.000Z'},
  'revoked-at-offset-zero': {revokedAt: '2027-01-01T00:00:00+00:00'},
  'revoked-at-no-zone': {revokedAt: '2027-01-01T00:00:00'},
  'revoked-at-lower-case-z': {revokedAt: '2027-01-01T00:00:00z'},
  'revoked-at-one-digit-fields': {revokedAt: '2027-1-1T0:0:0Z'},
  'revoked-at-non-ascii-digits': {revokedAt: arabicIndic('2027') + '-01-01T00:00:00Z'},
  'revoked-at-line-end-after': {revokedAt: '2027-01-01T00:00:00Z\n'},
  'invalidity-date-lower-case-z': {revokedAt: REVOKED, invalidityDate: '2027-01-01T00:00:00z'},
  'invalidity-date-one-digit-fields': {revokedAt: REVOKED, invalidityDate: '2027-1-1T0:0:0Z'},
}).map(([id, times]) => ({id, validationTime: chain.validationTime, evidence: chain.evidence,
  revocations: [{certificate: 'first', ...times}], expected: 'revocation-form'}));

const vector = {
  scope: 'Validation times in several forms for the example callers, and facts about a revoked TSA certificate whose times have a wrong form. A validation time is a text in whole seconds of UTC with a year of four digits that names a real date and time. The evidence of each caller is that of a case of an earlier vector that counts. No key and no signature was made, no certificate was revoked, and no TSA took part. The rules belong to this component.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  signaturesMadeForThisVector: false,
  cases,
  facts,
};
// The file holds ASCII only.
const ascii = value => JSON.stringify(value).replace(/[^\x00-\x7f]/g,
  character => '\\u' + character.charCodeAt(0).toString(16).padStart(4, '0'));
const list = items => '[\n' + items.map(item => '  ' + ascii(item)).join(',\n') + '\n ]';
const lines = Object.entries(vector).map(([name, value]) =>
  ` ${ascii(name)}: ` + (Array.isArray(value) ? list(value) : ascii(value)));
writeFileSync(process.argv[2] ?? new URL('../vectors/validation-time-forms.json', import.meta.url),
  '{\n' + lines.join(',\n') + '\n}\n');
