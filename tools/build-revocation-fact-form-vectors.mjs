// Builds vectors/revocation-fact-forms.json: facts about revoked TSA certificates in unusual JSON forms. The
// facts of a case are a JSON text, because a rewrite of the file would turn 4.0 into 4. The certificates, tokens,
// records and roots are those of timestamp-certificate-revoked.json, and nothing of them is copied. No key and no
// signature is made, and a rebuild yields the same bytes. An optional argument names another output file.
import {readFileSync, writeFileSync} from 'node:fs';

const {chains} = JSON.parse(readFileSync(new URL('../vectors/timestamp-certificate-revoked.json', import.meta.url)));
const {evidence} = chains.find(({id}) => id === 'no-facts');

const REVOKED = '2027-01-01T00:00:00Z', NOT_RENEWED = 'not-renewed-before-revocation';
const TOO_LATE = 'token-after-revocation', WRONG_FORM = 'revocation-form';
// The text of a list with one fact. certificate and reason are JSON texts, so each keeps the form that it has here.
const factText = ({certificate = '"first"', revokedAt = REVOKED, reason, invalidityDate} = {}) =>
  `[{"certificate":${certificate},"revokedAt":"${revokedAt}"` + (reason === undefined ? '' : `,"reason":${reason}`) +
  (invalidityDate === undefined ? '' : `,"invalidityDate":"${invalidityDate}"`) + '}]';

const cases = [];
const item = (id, expected, fact) => cases.push({id, validationTime: '2027-09-01T00:00:00Z', evidence,
  revocationsJson: factText(fact), expected});

item('certificate-null', WRONG_FORM, {certificate: 'null'});
item('certificate-a-number', WRONG_FORM, {certificate: '1'});
item('certificate-true', WRONG_FORM, {certificate: 'true'});
// The value of the number decides. After the reasons 0, 3, 4 and 5 the earlier token still counts.
item('reason-4.0', 'counts', {reason: '4.0'});
item('reason-4e0', 'counts', {reason: '4e0'});
item('reason-minus-0.0', 'counts', {reason: '-0.0'});
item('reason-1.0', NOT_RENEWED, {reason: '1.0'});
item('reason-4-and-a-digit-below-the-precision', 'counts', {reason: '4.00000000000000001'});
item('reason-4.5', WRONG_FORM, {reason: '4.5'});
item('reason-null', WRONG_FORM, {reason: 'null'});
item('reason-the-text-4', WRONG_FORM, {reason: '"4"'});
item('reason-true', WRONG_FORM, {reason: 'true'});
item('reason-1e400', WRONG_FORM, {reason: '1e400'});
item('reason-7.0', WRONG_FORM, {reason: '7.0'});
item('year-0000', NOT_RENEWED, {revokedAt: '0000-01-01T00:00:00Z'});
item('year-0000-superseded', TOO_LATE, {revokedAt: '0000-01-01T00:00:00Z', reason: '4'});
item('year-0000-leap-day', NOT_RENEWED, {revokedAt: '0000-02-29T00:00:00Z'});
item('year-0000-no-such-day', WRONG_FORM, {revokedAt: '0000-02-30T00:00:00Z'});
item('year-0001', NOT_RENEWED, {revokedAt: '0001-01-01T00:00:00Z'});
item('hour-24', WRONG_FORM, {revokedAt: '2027-01-01T24:00:00Z'});
// The revocation alone is after the token and has a reason after which the token counts.
item('invalidity-date-in-the-year-0000', TOO_LATE, {reason: '4', invalidityDate: '0000-01-01T00:00:00Z'});

const vector = {
  scope: 'Facts about revoked TSA certificates in unusual JSON forms. revocationsJson is the JSON text of the list of facts, so that each number keeps the form that it has. The certificates, records, tokens and roots are those of timestamp-certificate-revoked.json, and the evidence of each case is that of its case no-facts. No key and no signature was made, no certificate was revoked, and no TSA took part. The rules belong to this component.',
  issuedByTsa: false,
  timesAreSynthetic: true,
  signaturesMadeForThisVector: false,
  cases,
};
writeFileSync(process.argv[2] ?? new URL('../vectors/revocation-fact-forms.json', import.meta.url), JSON.stringify(vector, null, 1) + '\n');
