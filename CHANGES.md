# Changes

What changed for consumers of this component, by public snapshot, newest first.

## Draft 01 snapshot: empty timestamp certificate extensions

- The second reader raised an error for an empty certificate extension entry in an RSA response and in a direct call of the purpose check. It now refuses the entry at the certificate purpose check, as the JavaScript reference reader does. A whole ML-DSA-87 token with such an entry is still refused earlier, at the form of the signer certificate.

## Draft 01 snapshot: actual bytes, DER identifiers and dated upstream pins

- Renewal record readers and DER splitting now take the actual TypedArray byte range through native getters. Shadowed buffer, offset and length properties could make JWS and RSA renewals count an unrelated record or let a damaged timestamp signature pass. The Ed25519 verifier also checks R from the actual signature bytes.
- Both timestamp readers validate signed attribute type identifiers and the identifiers in the digest algorithm set as DER OBJECT IDENTIFIER contents. Empty, unterminated and non-minimal contents are refused with structural reasons, and the second reader gives the same reasons for a digest algorithm set that it cannot split. The RSA attribute readers apply the same check. The accuracy test comment now identifies one millisecond without seconds correctly.
- `readJws` now requires a Uint8Array, including Buffer, and reads its actual bytes. Previously it accepted strings and rejected plain Uint8Array inputs.
- An invalid extension type OID in an RSA response now fails at the certificate purpose check, before the certificate chain check.
- The source record adds the 2026-12-29 W3C PR #2078 and YubicoLabs external-branch pins. The draft records their v7 changes and dates the earlier PR head references.

## Draft 01 snapshot: reasons of the second reader

- The second reader now gives the same reason as the first one for wrong revocation facts beside a refused RSA response, and for a signature line whose signature is no base64 text. A token of a vector that lacks its change list is named by the comparison, which ended with an error before. No result of the JavaScript reader and no vector changes.

## Draft 01 snapshot: values read once and untested rules

- `revocationsAt` read the certificate of each fact twice, for every caller of it. The example caller for the RSA token read the facts twice, once for the RSA token and once for the chain, and the one for the time of a log checkpoint read the configured accuracy three times. Each is now read once. Only values that change between reads, such as accessors, gave another result. `tokenChain` takes one argument as before; `tokenChainWithFacts` is new and takes facts that are already read.
- The draft said that the verifier of a larger tree checks the number of path nodes before it calculates the root of the tile. It does so before it compares a root of such a tree, and the draft says that now. No result changes.
- Tests now fail if one of the two length checks around the copy of a CBOR map is removed, or if the RSA reader takes another accuracy than one second or an extension in the `TSTInfo`.

## Draft 01 snapshot: a member of the evidence that throws

- If reading the record of the evidence throws, also because the evidence is `null`, the example callers for the checkpoint signatures and for the time of a log checkpoint after the end of trust in a log key give `checkpoint-record` and `time-record` again. `tokenChain` reads a later link of the chain and a trusted root only when a rule needs it, so an accessor among them that is not needed or that a rule catches no longer lets an exception out. In the snapshot before this one the exception left the caller. Other accessors that throw can still do so.

## Draft 01 snapshot: keys, lists, certificate names and configured values

- `verifySyntheticLogKeyChange` and `verifySyntheticRecordLogKeyChange` refuse two steps with one public key, as the second reader does. They accepted them before, although nothing showed a change of the key.
- A list of revocation facts or of algorithms, the candidates too, with a missing element is refused, and so are facts that are no array. A missing element of a list of facts was left out without a word, and one of an algorithm list gave pairs with no number.
- The example callers that read a renewal record take its bytes as a `Uint8Array` as well as a `Buffer`, and refuse anything that is neither.
- The JavaScript readers read `maxFutureSkew` of a log policy once, as the other members.
- The certificate reader takes the attributes of one set in a name only in the order of their bytes, as DER writes them, and so does the second reader. Both took either order.
- A configured accuracy that is no nonnegative integer is an error. A negative one put the latest time of a token before its `genTime`. The draft now says that a chain takes no configured accuracy.
- The RSA response reader and the second reader refuse a token with a `SigningCertificateV2` beside the `SigningCertificate`. They accepted it before, although the draft says that a token with the second version does not count. The draft also says now when the fields of the `TSTInfo` are checked. The reader did that already.

## Draft 01 snapshot: times to the microsecond, and evidence read once

- The example callers and `tokenChain` now read the record, each link of the chain and each trusted root of the evidence once. Before, they checked the record that they read first and gave the chain the one that they read next, and `tokenChain` read a link again for its root and for the bytes its token covers, and the trusted roots again for each root. Evidence whose members can change between reads, such as an object with accessors, could count although neither value alone does. Parsed JSON cannot change in this way.
- The second reader now refuses a support list with its Boolean and no range, as the reference does. It accepted it before, and for `false` it gave the pair of the list as supported.
- A deadline and a `trustedUntil` keep their microseconds. Before, a part below one millisecond was dropped, so a token one microsecond before a deadline with such a part did not count. These times now have one form, UTC with at most six digits of a second, and another text is a `TypeError` when a caller comes to compare it. The caller for a log key with an end of trust still gives `no-validation-time` without a validation time, whatever `trustedUntil` holds. An offset, a date alone and February 30 were accepted before and read as some time.
- The RSA reader of `TSTInfo` refuses a time in the year 0000, as the reader of the ML-DSA-87 tokens and the second reader do.
- The example caller for the RSA token compares the time of that token to the microsecond with the validation time and with the latest time of the first renewal token. Before, it first cut the time of the RSA token to a millisecond. A token that was later than the other time by less than one millisecond could therefore pass, and the result could be `counts` instead of `before-the-first-token` or `earlier-than-the-first-token`. Only an RSA token whose time has a part below one millisecond was affected, and no vector has one. The validity of its certificates, the deadline and the revocations were already decided without this loss.
- `readRsaResponse` no longer returns `genTime`; `genTimeMicros` has the time in microseconds. No vector changes, and no signature was made. The second reader already compared to the microsecond and now checks this.

## Draft 01 snapshot: what the second reader says about a wrong vector, and the bytes of a JWS

- The second reader now names the file, the list and the case for more mistakes in a vector. A case without an `id`, a time of a wrong form or an unknown certificate name ended the run with an error that did not name the case, and `NaN`, `Infinity` and a whole number of more than 4300 digits named only the file. If it cannot use a part of a case, that is now a difference of this case, and the other cases are still compared. An `id` that is blank or holds a character that cannot be printed, such as a line break, is refused. The draft says which mistakes can still end the run without the name of a case.
- For a changed RSA response that names an unknown response in `of`, the reader left out this case and all later ones of the list without a word. An added case of this kind passed at the end of a list, and a changed one gave only another number of cases. Each is now a difference.
- It compared the certificate periods in `rsa-timestamp-certificate-validity.json` only for the roots that `rootPeriods` names, so an empty `rootPeriods` passed. Now each root of the vector must have its period as a list of two times, and a period of no certificate is refused. It did not compare `genTime` and `latestTime` of this vector, although the draft said so, and now does.
- In `timestamp-token-not-read.json`, another `source` or an unknown member in `fieldTokens`, a limit that is `null`, and a `limit` beside a token that the reader reads passed. They are now refused.
- The example caller that decides on the time of a log checkpoint dropped the highest bit of each byte when it read a compact JWS, and took other text after its signature. It now reads a JWS as the caller for the JWS signature does. No result of the caller was wrong: a compact JWS holds no public key, so it gives `content-not-covered` in any case. The second reader took such text too and now refuses it. The draft said that no part of this component checks the header of a JWS for repeated names; the reader for the JWS signature does.
- After a difference, or with another number of cases, the second reader no longer runs its self checks, which take the vectors as right. No vector changes. It still compares 3736 cases of sixty-one vectors.

## Draft 01 snapshot: the form of a validation time

- An example caller with a validation time now takes only a text in whole seconds of UTC with a year of four digits that names a real date and time, such as `2027-01-01T00:00:00Z`. For any other form, such as a fraction of a second or an offset, and without a validation time, the result is `validation-time-form`, before every other rule. The caller for the time of a log checkpoint after the end of trust in the log key keeps its rules for a missing time. `coverage` gives the same result for a verification time of another form, and `revocationsAt` throws a `TypeError` for a validation time of another form or none.
- This corrects wrong results of every example caller with a validation time: those for the chain of tokens, the RSA token, the operation signature, the JWS signature, the log checkpoints and the time of a log checkpoint after the end of trust in the log key, also for a stored log proof. Before, a validation time without a zone, such as `2027-01-01T00:00:00`, `2027-01-01 00:00:00` or `Jan 1, 2027`, was read in the zone of the machine. East of UTC, by up to 14 hours, evidence could still count for that long after a deadline, the end of a certificate, the end of trust in a log key or a revocation, or be refused as earlier than its last token. West of UTC, by up to 12 hours, evidence could count for a validation time that is that much earlier than its last token, or be refused that much too early. A day that does not exist was read as a later one, February 30 of 2027 as March 2. A caller that gave `Z`, an offset or only a date such as `2027-01-01` got the same result on every machine. The reference took the validation time from the caller and never from the evidence, and still does.
- `revocationsAt`, called directly, returned no facts if it could not read the validation time.
- The second reader read a validation time with `strptime`, which also takes a small `z`, fields with one digit and other decimal digits, and it had no year 0000. It now has the rule of the draft for every time that it reads. For the `chains` of the caller rule order vector, a validation time in the evidence replaced the one of the caller, and in the runs of the two rule pair vectors one beside the facts did. No vector has such a time. Now the first has no effect, and the second is a difference.
- `vectors/validation-time-forms.json` is new: 78 cases of a validation time and nine of a fact with a time of a wrong form. No result of an earlier vector changes, and no signature was made.
- For a token that a vector gives as changes to another one, the second reader now compares the stated `genTime` and accuracy, and the SHA-256, with the bytes that the changes make. It compared only the accuracy, and with the other token. For every token it now compares the whole accuracy and not only its beginning. One of its self checks runs it on an altered copy of the vectors, and that run must fail at the statements and name what was altered. It compares 3736 cases of sixty-one vectors.

## Draft 01 snapshot: the results that the vectors state

- The second reader now checks, before it compares the cases, that each list of cases with stated results has them in the form of that list and is not empty. A statement of a result that is missing, that has an unknown value or that its list does not use ends the run and names the file, the list and the case. Before, such a mistake could pass as equal, for example in `log-equal-size-checkpoint.json` or beside `rule` in `log-record-older.json`, or end the run without a name. The draft names what is still not found, such as another rule with the same reason. No stated result was wrong, no vector changes, and the rules of the reference are unchanged.
- For each token that a vector holds with its time, it now compares `genTime` and the accuracy with the bytes of the token. Before, a wrong or missing accuracy could pass as equal in many vectors. The signed attributes vector states no accuracy.
- For the three inputs that break two rules it now also compares the rule that the vector states. `false` is not equal to 0 any more, and `NaN`, `Infinity` and a member that is there twice are refused in a vector. A case of a chain over the operation record that names another record is a difference. A whole number of more than 4300 digits as the reason of a fact is a wrong form; it ended the run before.

## Draft 01 snapshot: how a fact about a revoked certificate is written

- `vectors/revocation-fact-forms.json` is new: 21 cases on the certificate, the reason and the times of such a fact in JSON. The reference is unchanged, no result of an earlier vector changes, and no signature was made.
- The draft now says that a reason in JSON is read as an IEEE 754 binary64 number and that its value decides, not the way it is written, so `4.0` is the reason 4, and that the year of a time can be `0000`. The reference did this already. The second reader refused both and now reads them. It stopped with an error if the certificate of a fact was `null`, a number or `true`; now the facts have a wrong form.
- The README said that earlier tokens stay valid if the revocation has a stated reason other than a compromise. That was too wide: this holds for the reasons 0, 3, 4 and 5 only, as the draft says. `certificateHold` and the others ask for a renewal.
- Many groups that the second reader compares have the result `accepted` and the value beside it in `expected`. It took such a case without `expected` as equal. It is now a difference unless its group is listed with the number of these cases; 108 cases in 27 groups are. It compares 3649 cases of sixty vectors.

## Draft 01 snapshot: revoked certificates and a stored log proof

- `vectors/stored-proof-revocations.json` is new: 25 cases with facts about revoked TSA certificates for a stored log proof or a change of the log key. No result of an earlier vector changes, and no signature was made.
- The second reader did not read such facts for a stored proof or a change of the log key after the end of trust in a log key, so it counted a time that the rules refuse. It now does. For the log key end pair vector it no longer looks at the evidence before that end. A difference between two results now shows both. It compares 3628 cases of fifty-nine vectors.
- The draft names the three roots of the runs for the RSA token, and says which runs of the log key end pair vector have every combination.

## Draft 01 snapshot: the key of a revoked certificate

- A fact about a revoked certificate now asks for a renewal of every token whose key has the same bits, whatever algorithm identifier and parameters the certificate has. If both keys have `rsaEncryption` or `id-RSASSA-PSS`, the same modulus is enough. A fact with a reason under which earlier tokens stay valid is an exception: as before, it is about its certificate alone. Before, the example callers counted a token although the caller knew of a revoked certificate with its RSA modulus and another exponent, or with its key under `id-RSASSA-PSS`.
- A fact whose certificate has a key that Node.js cannot use, such as one of an unknown algorithm or an elliptic curve key that is not on its curve, no longer makes the example callers fail with an error. Unless its bits are those of the token, a key of an unknown algorithm or an elliptic curve key is another key. An RSA key that Node.js cannot use is still the key of a token with the same modulus.
- A fact with an ML-DSA-87 or RSA key that does not have the stated form now has a wrong form, so no token counts, whatever the reason and also before the limit of the fact. The same holds for any key whose algorithm has more than one element after the identifier or one with a tag of more than one byte. For a log key with an end of trust the caller reads the facts only after that end.
- `vectors/timestamp-revocation-keys.json` is new: 169 cases with stored tokens. No result of an earlier vector changes.
- The second reader follows the same rules, and now refuses two cases with one name in a group that it compares. It compares 3603 cases of fifty-eight vectors.

## Draft 01 snapshot: the exponent of an RSA key

- The readers of the RSA timestamp responses now refuse a certificate whose RSA exponent is even, below 3 or not below the modulus. Before, they accepted every positive exponent. Under the exponent 1 anyone can compute a signature that verifies, so a caller that trusted a root with this exponent could be given a forged response. The size of the modulus still has no lower limit.
- `vectors/rsa-timestamp-key-exponent.json` is new: 22 cases, one of them such a forged response, made without a private key.
- No result of an earlier vector changes. Three cases of `vectors/rsa-timestamp-root-form.json` now fail at an earlier condition, and `superseded.json` lists them with `condition` in place of `expected`. A reader of that index must use the members that an entry has.
- The second reader now compares 3434 cases of fifty-seven vectors.

## Draft 01 snapshot: revoked certificates after the end of a log key

- `vectors/log-key-end-rule-pairs.json` is new. It has the results of the caller for a log key that has ended for 56220 combinations of a log, evidence, a validation time and facts about revoked certificates, and 46 single cases. Every two rules of this caller that can fail together now do so in a test. Before, one test gave this caller a fact, and no vector did.
- The draft said that nothing counts if the facts have a wrong form. It now says that no token counts. Until the end of trust in a log key, and without a configured end, the caller uses no token and reads no facts, so the time of a checkpoint counts whatever the facts are. The reference did this already.
- The draft now says where this caller checks the form of the facts, and that the result is `token-chain` followed by `revocation-form`. The second reader ignored facts for this caller and now reads them.
- No rule of the reference and no result of an earlier vector changes.
- The second reader now compares 3412 cases of fifty-six vectors.

## Draft 01 snapshot: pairs of rules of the other callers

- `vectors/caller-rule-pairs.json` is new. It has the results of the callers for the RSA token, the operation signature and the two checkpoint signatures for 50700 combinations of evidence, and 60 single cases. Every two rules of a caller that can fail together now do so in a test. Before, only the caller for the JWS signature had such a test.
- The draft now says that the caller for a checkpoint signature checks the form of the facts about revoked certificates after the record, the log key and the checkpoint. The reference did this already. The second reader checked the form first and now follows the draft.
- No rule of the reference and no result of an earlier vector changes.
- The second reader now compares 3306 cases of fifty-five vectors.

## Draft 01 snapshot: chains of three timestamp tokens

- `vectors/timestamp-token-chain-of-three.json` is new: 19 cases. No earlier case failed if a caller compared only the first renewal record, or only the last, with the token before it. Such a caller lets a chain count although one of its tokens renews another token.
- Four of the cases test the time of a token in the middle or at the end of the chain. A caller that checks the order of the tokens at one link only, or not the certificates of a middle token, passed all earlier cases. So did one that refuses a good chain because its last token, and not only the next one, is later than a revocation.
- The draft now says that the two rules for revoked certificates go from token to token, so that the earlier token decides if two fail different rules. Both readers already did this.
- No rule and no result of an earlier vector changes.
- The second reader now compares 3216 cases of fifty-four vectors.

## Draft 01 snapshot: the JWS signature beside the RSA token

- `vectors/jws-signature-beside-the-rsa-token.json` is new: ten cases in which the JWS signature counts. In six of them the RSA response beside it is a changed copy that is not valid, so a JWS signature that counts says nothing about the RSA token. Three cases show that the end of the TSA certificate is no deadline for the JWS signature.
- The same vector states the results of the caller for the JWS signature for many combinations of evidence. 15120 come from the JWS verification vector, but only 1008 of them reach the rules of the token chain. 8262 come from the JWS signature vector, and 1200 use new tokens. A test compares each result with the first rule that fails.
- The caller rule order vector has no case for some pairs of rules of the token chain that can fail together: for example, a token can be from outside its certificates and after the deadline. The new combinations hold every pair of rules of the token chain that can fail together. For the other callers, the draft now says that no test shows this. The order of the rules does not change.
- The draft now says that `unread` does not show that the parts of a token that the reader does not read are well formed.
- No rule and no result of an earlier vector changes.
- The second reader now compares 3197 cases of fifty-three vectors.

## Draft 01 snapshot: tokens that the reader does not read

- The chain of ML-DSA-87 tokens has a second output, `unread`. It is true if the first check that fails for a token is one of 18 named limits of the test reader, such as a token without a nonce. Before, nothing told such a token from one with a false signature. No result changes, and `unread` never makes a signature count. The draft gives the order of the checks, the clause that allows each form, and the forms that are not in the list.
- The draft now says that `token-not-verified`, and `certificate-chain` for an RSA response, do not prove that a token or certificate is false.
- `decodeDraftSupportList` now refuses a support list with more than 64 items in the list, in its parent algorithms or in its child algorithms. This is stricter: before, a direct call had no limit. The pinned draft has none either; the limit belongs to this component and is the one of the CBOR reader.
- The test reader no longer writes the parts of a refused token into its error. For a token with very many elements this could take many seconds. The results do not change.
- The draft now says that the largest checkpoint size, 2^53 - 1, is a limit of this component and not an error in the form of a checkpoint.
- `superseded.json` is new. It lists the 27 cases of earlier vectors whose result a later rule changed, with the earlier and the present result. The lists in the vectors stay as they are.
- `vectors/timestamp-token-not-read.json` is new: 107 chains, 51 of them with `unread` true. `vectors/support-list-length.json` is new: six lists, three of which are read.
- No result of an earlier vector changes.
- The second reader now compares 3170 cases of fifty-two vectors.

## Draft 01 snapshot: verification of the JWS signature

- The rules for the JWS signature at a validation time now begin with its verification, under a public key that the caller holds. Before, the draft asked only whether a token covered the JWS and its key. A caller that takes both from the covered bytes without verifying them could let a signature count that nobody made. The example callers compared both with fixed bytes, so no such signature counted in them.
- Two results are new, and both come before the others: `jws-not-read` for a JWS outside the form that this reader reads, and `jws-not-verified` for a key that is refused or a signature that does not verify. The reader reads only a header whose single member is `alg` with the value `EdDSA`, which is narrower than RFC 7515.
- `vectors/jws-verification.json` is new: 80 cases, three of which count.
- `vectors/ed25519-identity-key.json` is new: nine cases that only the check of the public key refuses, in an operation record, in the checkpoints and in the JWS. The check itself does not change.
- No result of an earlier vector changes.
- The second reader now compares 3043 cases of fifty vectors.

## Draft 01 snapshot: equation of an Ed25519 signature

- An Ed25519 signature whose `R` is a point of small order is now invalid in an operation record and in a checkpoint. Before, Node.js 24.15.0 accepted such a signature and Node.js 24.22.3 did not. Only the holder of the private key can make one, for any key. The result for other signatures does not change.
- The draft now states which equation decides: the one of RFC 8032 without the cofactor, with `k` reduced modulo L. Both checks already used it. A verifier that uses the cofactor accepts more signatures.
- Correction: the draft and the README said that OpenSSL 3.5.9 refuses keys of small order. Node.js makes this check, which came with its releases 24.19.0 and 26.5.0. OpenSSL 3.5.9 does not.
- `vectors/ed25519-signature-equation.json` is new: 37 signatures of an operation and five pairs of checkpoint signatures, as parameters without signature bytes.
- No result of an earlier vector changes.
- The second reader now verifies Ed25519 signatures and checks Ed25519 keys in Python, and compares 2954 cases of forty-eight vectors.

## Draft 01 snapshot: content of a covered operation record

- The draft now requires a covered operation record to hold the public key and the signed content of the listed signature, not only the signature. Before, the example caller for a timestamp token compared only the signature, so a valid token over a record with another key or content counted. The caller for the time of a log checkpoint and the second reader already compared all three. This is stricter: no result changes from refused to counted. Steps 1 and 2 of the draft read the same bytes, and a caller that follows them already refused such a record.
- The draft now says which members are not compared, such as `signingAlgorithm`. The COSE public key states the algorithm.
- The draft now has a caller with a validation time for the operation signature, as for the RSA token, the checkpoint signatures and the JWS signature. The rules for a chain of tokens do not change.
- `vectors/operation-record-content.json` is new: 43 cases, each with a result of the caller without a validation time and one of the caller with it.
- No result of an earlier vector changes.
- The second reader now compares 2882 cases of forty-four vectors.

## Draft 01 snapshot: JWS signature at a validation time

- The draft now has rules for the Ed25519 signature of the compact JWS in the outer snapshot at a validation time. Before, it had them only for the operation record, the RSA token and the checkpoint signatures. Without evidence the signature does not count at any time. With evidence, the covered bytes hold the snapshot and the public key of the JWS, and the chain of ML-DSA-87 tokens meets the rules of the other callers, with the deadline of 2026-12-02T00:00:00Z. The time of the RSA token has no part in this.
- The draft now states what the caller without a validation time answers for this signature: whether a token covered it in time, not whether it still counts later. That caller and its results do not change.
- `vectors/jws-signature-at-a-validation-time.json` is new: 49 cases, each with a result for the JWS signature and one for the RSA token.
- `vectors/log-checkpoint-size-digits.json` is new: three checkpoints with sizes of 4300, 4301 and 5000 digits. The reference modules already refused them. The second reader stopped with an error of Python on the last two and now refuses them too.
- No result of an earlier vector changes.
- The second reader now compares 2839 cases of forty-three vectors.

## Draft 01 snapshot: order of the rules of the example callers

- The draft now states the order of all rules of the example callers for the RSA token and for the two Ed25519 checkpoint signatures. Both readers already had this order, and no result changes.
- `vectors/caller-rule-order.json` is new: 81 cases. In 71 of them two rules of a caller fail, and the result is that of the earlier one. The other ten test single conditions, such as the signed content in a record that a log entry fixes. No earlier case failed without that check.
- The second reader now compares 2787 cases of forty-one vectors.

## Draft 01 snapshot: validity period of the certificates of the RSA token

- Before, the example callers for the RSA token of the outer snapshot compared a time only with the ends of its two certificates, although the draft requires every timestamp token to be from the validity period of its certificates. So a token counted from before the start of a certificate, or if only its accuracy of one second passed the end. Now it does not count, with the new result `first-token-outside-its-certificates`. This is stricter: no result changes from refused to counted. The result comes directly after `before-the-first-token`, so some refused cases have this name now.
- `readRsaResponse` in `reference/rsa-timestamp-response.mjs` now also returns `validity`, `genTimeMicros` and `accuracyMicros`, which `withinValidity` takes.
- No result of an earlier vector changes.
- `vectors/rsa-timestamp-certificate-validity.json` is new: 41 cases.
- The draft now names the `noRevAvail` extension of RFC 9608 among those that the readers refuse. They already did this. `vectors/timestamp-certificate-no-revocation-extension.json` is new: six cases.
- The tests give a program that they start 120 seconds instead of 15, and try again to remove a temporary directory that is in use.
- The second reader now compares 2706 cases of forty vectors.

## Draft 01 snapshot: values of the fields in a TSTInfo

- Before, the readers did not check the encoding of the policy, the serial number and the nonce in the `TSTInfo` of a timestamp token. The reader of the RSA responses only compared the policy and the nonce with those of the request, if it has them. So a token counted with values that are not in DER, which RFC 3161 section 2.4.2 requires. Now it does not count. A negative value and a serial number of more than 20 bytes are accepted, because the RFC does not forbid them.
- Before, the reader of the RSA responses did not read `ordering`. Now a response fails `token-form` if the value is not TRUE as DER writes it.
- Before, the reader of the RSA responses did not read `tsa`, so a response counted that names another TSA. RFC 3161 section 2.4.2 requires a subject name of the certificate. Now `tsa` holds the subject of the certificate, byte for byte. This is the new rule `tsa-name`, between `imprint` and `request-form`.
- `readRsaTstInfo` in `reference/rsa-timestamp-response.mjs` now takes the subject of the certificate as a third argument.
- No result of an earlier vector changes.
- `vectors/timestamp-token-values.json` is new: 112 cases.
- The draft now states three rules that the readers already applied: which characters are whitespace around and in a covered record, that a hex or base64 value in it is not empty, and that an empty string does not stand for `null` in an outer record. It also states that a record with an empty array of checkpoint notes proves no time.
- `vectors/record-form-boundaries.json` is new: 77 cases of covered, outer and later records.
- `vectors/log-older-proof-small-trees.json` is new: 15 cases of stored proofs from trees of five and nine entries.
- The draft now also states that the CBOR maps, their keys and the items of a support list have the shortest heads and definite lengths, that the key check accepts an Ed25519 key of mixed order, and that an entry index is at most 2^53 - 1. The readers already did this.
- `vectors/source-v6-cbor-head-forms.json` is new: 79 maps of the sign extension.
- `vectors/ed25519-public-key-accepted.json` is new: seven public keys that the key check accepts.
- `vectors/log-proof-artifact-forms.json` is new: 38 copies of a stored log proof.
- The second reader now compares 2659 cases of thirty-eight vectors.

## Draft 01 snapshot: versions and DER encoding of timestamp tokens

- Before, the readers accepted any version of `SignedData`, `SignerInfo` and `TSTInfo` in a timestamp token, and the draft said that they do not read them. RFC 5652 sections 5.1 and 5.3 require 3 and 1 for these tokens, and RFC 3161 defines only version 1 of `TSTInfo`. Now an ML-DSA-87 or RSA token with another version does not count.
- Before, a token counted if its signature was valid over signed attributes that are not in the order of DER, which RFC 5652 section 5.3 requires. Now it does not count. For an RSA response this is the new rule `attribute-order`, between `certificate-identifier` and `signature`.
- Before, the readers did not check the values of an attribute whose type they do not know, so a token counted with values that are not DER or are not in order. Now the values of each attribute are whole DER elements in the order of their bytes. An RSA response without this fails `attribute-order`.
- Before, the draft accepted zero bits at the end of a key usage, although DER leaves them out. Now a token does not count if the certificate of its signer or its root has them. A revocation of such a certificate still applies to the tokens under its key.
- The set of digest algorithms is still not checked. The draft now gives the reason: RFC 5652 lets an implementation accept a signer whose digest algorithm is not in it.
- `readRsaTstInfo` in `reference/rsa-timestamp-response.mjs` is new. It reads the `TSTInfo` of an RSA token without a signature, for the tests.
- 13 results in `rsa` of `timestamp-signed-attributes.json` change from `signature` to `attribute-order`. Seven results change from accepted to refused: two in `cases` of the same vector, one each in `cases` and `roots` of `timestamp-certificate-form.json`, and one each in `forms` of `timestamp-certificate-purpose.json`, `forms` of `timestamp-certificate-key-usage.json` and `roots` of `rsa-timestamp-root-form.json`. The bytes of these vectors do not change. All other results of the earlier vectors are the same.
- Before, the second reader took the record that the first item of a chain names, and not the operation, as what the first token covers. No earlier vector has such a chain. Now it takes the operation, as the reference reader does.
- `vectors/timestamp-token-versions.json` is new: 104 cases, and the list `superseded` with 16 of the changed results.
- `vectors/timestamp-key-usage-encoding.json` is new: 56 cases, and the list `superseded` with the other four.
- The second reader now compares 2338 cases of thirty-three vectors.

## Draft 01 snapshot: critical extensions, RSA certificates and signed attributes

- Before, the readers of the ML-DSA-87 and RSA timestamp tokens accepted a certificate with a critical extension that they do not know, and the draft said so. RFC 5280 section 4.2 requires a system to reject such a certificate. Now a token does not count if the certificate of its signer or its root has a critical extension that the readers do not process. An unknown extension that is not critical is still accepted.
- Two rules of this component go with it. A root with a critical extended key usage is refused, because the readers do not apply the purposes of a root, and so is an RSA certificate with a critical key identifier.
- Four results of two earlier vectors change by this rule: `unknown-critical-extension` in `forms` and `cases` and `rsa-unknown-critical-extension` in `rsa` of `timestamp-certificate-purpose.json`, and `extension-unknown-and-critical` in `roots` of `timestamp-certificate-form.json`. The RSA case was refused before too, under another rule. The bytes of the vectors do not change.
- `vectors/timestamp-certificate-critical-extension.json` is new: 78 cases of extensions that are critical or not, and the list `superseded` with the four changed results.
- Before, the reader of the RSA timestamp responses left the form of both certificates to the certificate parser of Node.js. It counted a response under a root with bytes after it, with another version or with a time in a wrong form. Now the draft gives the form of both certificates, and the reader refuses any other under the rule `certificate-chain`. 65 inputs of the new vector `rsa-timestamp-root-form.json` were read before and are refused now, all with a changed root, which only the caller supplies; none changes the other way.
- `readRsaResponse` in `reference/rsa-timestamp-response.mjs`, which only the tests import, now takes `root` as the DER bytes of the certificate and no longer as an `X509Certificate`. A root that cannot be read is now refused by the reader.
- The reader now refuses an RSA certificate with name constraints, certificate policies or another extension under `2.5.29` that the draft does not list.
- The draft now states that also the second reader leaves some values of an ML-DSA-87 token unread, as before.
- `vectors/rsa-timestamp-root-form.json` is new: 258 changed copies of the RSA root, 32 of which are accepted, eight pairs of key identifiers and three changed responses. No signature was made for it.
- The second reader now compares 2178 cases of thirty-one vectors.
- Before, the readers counted an ML-DSA-87 token whose signing-time or algorithm protection attribute has no value, more than one or a damaged one, and they did not read the algorithm protection. RFC 5652 section 11.3 and RFC 6211 section 2 require one value. RFC 6211 section 3.1 requires that the algorithms in the attribute are those of the signer. Now a token that breaks one of these rules does not count. A token without the attribute still counts.
- The readers know the algorithm protection attribute under two identifiers: 1.2.840.113549.1.9.52, which RFC 6211 prints, and 1.2.840.113549.1.9.16.2.52, which IANA registers.
- `vectors/timestamp-signed-attributes.json` is new: 79 ML-DSA-87 tokens, 54 of which counted before and are refused now, and 83 changed copies of the RSA response. 54 of these were refused before under the rule `signature` and are refused now under `signed-attributes`. Its list `superseded` has one result of an earlier vector that changes in the same way: `rsa-signing-time-with-a-damaged-length` in `rsa` of `timestamp-certificate-purpose.json`. The bytes of that vector do not change.
- Correction: the draft said that only RFC 5652 forbids a repeated signed attribute, for three types, and that it is a rule of this component for every other type. RFC 5035 forbids it too for the certificate identifier, and RFC 6211 for the algorithm protection attribute. The readers refuse every repeated type, as before.
- Before, the draft gave no limit on the nesting of a covered JSON record, and the two readers failed at different depths. Now a record with more than 64 levels covers nothing. The deepest record in the earlier vectors has four.
- Before, the reference readers ended in a `RangeError` for a covered record or an outer record with a member of several million characters, and for a proof artifact with several thousand levels. Now they read the long member and refuse the artifact.
- The second reader now refuses inputs that it read before or on which it failed: an integer in the place of a hex or base64 value, another value in the place of an object, an unknown signature scheme or a missing key in a log policy, and an entry index such as `2.0`. The reference readers refused them before. It now restores a proof artifact with an empty member, as the reference reader does.
- `vectors/record-reader-boundaries.json` is new: 128 changed records, proof artifacts and log policies. No signature was made for it.
- Before, the readers counted an ML-DSA-87 token whose signer certificate has a key usage bit for key establishment or encryption, which RFC 9881 section 5 forbids, or the bit `keyCertSign` without the CA flag, which RFC 5280 sections 4.2.1.3 and 4.2.1.9 forbid. Now they refuse it. The reader of the RSA responses now refuses `keyCertSign` without the CA flag too. It does not check the bits of RFC 9881, which is not about RSA keys. The rules for the root do not change.
- Two results of an earlier vector change by this rule: `digital-signature-and-decipher-only` and `digital-signature-and-certificate-signing` in `forms` of `timestamp-certificate-purpose.json`. The bytes of that vector do not change.
- `vectors/timestamp-certificate-key-usage.json` is new: 59 cases, and the list `superseded` with the two changed results.
- All other results of the earlier vectors are the same.

## Draft 01 snapshot: input forms and times of log checkpoints

- Before, the log verifier read a signature line whose key name has U+0085, and refused one with U+FEFF; now it refuses U+0085 and reads U+FEFF. It takes "Unicode space" as the Unicode property `White_Space`.
- Before, the log verifier refused a checkpoint whose origin starts with U+FEFF; now it reads the checkpoint if the policy has the same origin. U+FEFF before another origin is still refused.
- Before, the token reader of the tests read a token whose outer element or signed attribute has another tag than a sequence; now it refuses the token.
- Before, the draft did not require the time of a timestamp token to be in the validity period of its own certificates, and the example callers of the tests counted a token from outside it. Now such a token covers and renews nothing. For this, `checkFixedToken` in `reference/fixed-timestamp-token.mjs`, which only the tests import, also returns the two periods as `validity` and the TSA certificate as `signer`, and the file has the new export `withinValidity`.
- Before, a renewal of the RSA timestamp token had to come before the end of its TSA certificate. Now it must also come before the end of its root, which is 16 seconds earlier in the vectors.
- By these two rules one result of the tests changes: a renewal dated 2036, after the end of the RSA root and under a certificate that ends in 2027, no longer counts.
- Before, the example callers of the tests read a covered JSON record with a parser that keeps the last of two members with the same name, ignores invalid UTF-8 and reads damaged hex and base64, and the draft gave no rule. Now a record with such a form covers nothing. The draft gives the rules and the members of each kind of record.
- Before, no example caller took a validation time, so an ML-DSA-87 token counted after its certificates had ended, and the draft did not say so. Now the draft gives the rules for a validation time: each ML-DSA-87 token must be renewed by a later one before its certificates end. New example callers apply them to the operation record, to the RSA timestamp token and to the two Ed25519 checkpoint signatures. The earlier callers keep their results and answer only whether a token could cover at its time.
- Before, the example caller for the RSA timestamp token required a renewal at any time, although the draft requires one only after the deadline. A new caller with a validation time counts the token alone before the deadline, up to the end of its certificates. If a renewal is given, the whole chain decides.
- Before, a caller could not say that a TSA certificate was revoked. The new example callers with a validation time take such facts, and the draft gives the rules. If the stated reason is 0, 3, 4 or 5, tokens from before the revocation still count. For another reason, or none, another key must have covered the token before the revocation and the invalidity date. Without facts, revocation is not checked, as before.
- Before, the example callers of the tests read an RSA timestamp response without its status, its request, and the certificate identifier in the token, and the draft did not give the rules. A response with a rejection status and a token counted, and so did one whose certificate had been exchanged for another with the same key. Now the draft gives seventeen rules, and such responses do not count. 85 inputs of the new vector counted before and do not count now; none changes the other way.
- Before, the reader of the ML-DSA-87 timestamp tokens did not compare the certificate in a token with the identifier in its signed attributes, or with the name in `SignerInfo`. It read a token whose certificate had been exchanged for another one with the same key. Now it refuses such a token, and one without an identifier in the form that the draft gives. 59 tokens of the new vector were read before and are refused now; none changes the other way.
- Before, the readers of the timestamp tokens did not read the purpose of the certificate, as the draft said for the ML-DSA-87 tokens. The holder of any certificate from the same root could sign a token that counts. Now the certificate of an ML-DSA-87 or RSA token must be one for timestamping only, and its key usage, if stated, must allow signatures. Seven ML-DSA-87 tokens of the new vector were read before and are refused now; none changes the other way.
- Before, the reader of the ML-DSA-87 timestamp tokens left the form of both certificates to the certificate parser of Node.js. It read a token under a root with bytes after it, with another version or with a time in a wrong form. Now the draft gives the form of both certificates, and the reader refuses any other. It also refuses extensions such as the key identifiers, which the certificates of TSAs in use usually have, and a `genTime` in the year 0000. 51 inputs of the new vector were read before and are refused now; none changes the other way.
- The other results are the same, and no earlier vector changes.
- `verifySyntheticLogKeyChange` is new. It verifies a log proof across a change from one ML-DSA-87 key to another in two steps that share one checkpoint. It refuses if the old key signed a smaller tree later than the new key signed a larger one, which the two steps alone accept.
- `syntheticRecordLogEntry` and `verifySyntheticRecordLogProof` are new. They give and verify the log entry of a record that is not a compact JWS, under the new label `CCWRL1`. `verifySyntheticOlderRecordLogProof` and `verifySyntheticRecordLogKeyChange` are new too, and verify such a proof after a larger checkpoint is accepted or the log has changed its key.
- The draft now gives six conditions under which a relying party can use the time of an ML-DSA-87 log checkpoint as coverage of a classical signature. It must list the log as a source of time, and the time of a self-operated log does not count. The component does not make this decision. After a change of the log key, each time counts only while the relying party lists the key that signed it.
- The draft now gives rules for the time of a checkpoint after the end of trust in the log key, which the relying party configures. The time then counts only if an ML-DSA-87 timestamp token covered the whole checkpoint and the log key before that end. The end of a key is configured for each key, also after a change of the log key, and it is not the withdrawal of a log, after which no checkpoint counts. New example callers apply the rules at a validation time.
- The draft now states the form of a checkpoint note and the limits of the log verifier: at most 16 signatures in a note, at most 255 bytes in an origin under the `ml-dsa-87` policy, and lowercase hex for key IDs, public keys and path nodes. It also states that a checkpoint of size 0 is refused, as before.
- The draft now gives the whole form that the test reader requires of a timestamp token. The token holds one certificate, one `SignerInfo` with an issuer and a serial number, a nonce, and SHA-512 without parameters. It has no CRLs and no `tsa` or `extensions` field. The reader refused tokens without this form before as well, and a general verifier must read more.
- The draft now states that `syntheticJwsLogEntry` accepts any nonempty ASCII bytes and does not check that they are a compact JWS, as before.
- The draft now gives the inputs that the vectors take from other files, with the meaning of placeholders and lengths. It also gives the member names of the outer record and the proof artifact, and the byte form of the later record. The formats do not change.
- `vectors/input-form-rejections.json` is new: 173 refused inputs, each with the name of its rule, and 32 accepted inputs. 17 of them had another result before.
- `vectors/accepted-input-limits.json` is new: 52 accepted inputs, most of them valid inputs that a stricter check would refuse, and 16 refused inputs. Two of them had another result before.
- `vectors/log-key-change.json` is new: 17 cases with the result of each step and of the function.
- `vectors/timestamp-token-fields.json` is new: thirteen validly signed tokens with another form that are refused, each with the name of its rule, and one that is read.
- `vectors/log-time-coverage.json` is new: 20 cases of coverage by the time of a checkpoint, three of which count, and four inputs of the entry functions.
- `vectors/log-record-older.json` is new: 30 cases of a stored record proof after a larger checkpoint or a key change.
- `vectors/timestamp-certificate-validity.json` is new: 25 validly signed tokens with a time inside or outside the validity period of a certificate.
- `vectors/covered-record-form.json` is new: 41 records under valid tokens, 33 of which cover nothing for the form of the record.
- `vectors/timestamp-token-chain.json` is new: 43 chains of up to three tokens at a validation time, twelve of which count.
- `vectors/log-time-after-key-end.json` is new: 48 cases of the time of a checkpoint before and after the end of trust in the log key, fifteen of which count.
- `vectors/classical-evidence-at-a-validation-time.json` is new: 26 cases of the RSA timestamp token and 20 of the two Ed25519 checkpoint signatures at a validation time.
- `vectors/timestamp-certificate-revoked.json` is new: 105 cases with facts about revoked TSA certificates.
- `vectors/timestamp-signer-certificate.json` is new: 62 ML-DSA-87 tokens, two of which are read, and sixteen chains that compare a token with a copy whose certificate was exchanged.
- `vectors/timestamp-certificate-form.json` is new: 196 changed root certificates and ten validly signed tokens, for the form of the certificates of a timestamp token.
- `vectors/timestamp-certificate-purpose.json` is new: 93 forms of the certificate fields after the public key, eleven ML-DSA-87 tokens, four of which are read, six chains, and 28 changed copies of the stored RSA responses.
- `vectors/rsa-timestamp-response.json` is new: 84 RSA timestamp responses with their requests, ten of which count, and 127 refused forms of them.
- `tools/second-reader/` is new: a reader in Python that follows the draft and compares 1482 cases of twenty-six vectors. It has the same author as the reference modules and is no proof of interoperability.

## Draft 01, ninth snapshot: form of timestamp tokens

- The draft now states the form that the test reader requires of a timestamp token. A `genTime` that is no real date and time, an hour of 24, a second of 60, a repeated accuracy field, bytes after the signed content and a repeated signed attribute are refused.
- The renewal rule now names only the end of the TSA certificate validity. The rule for a covered checkpoint names the log key and the whole checkpoint note, which includes the signature.
- `vectors/timestamp-token-form.json` is new: two tokens that are read, and 22 validly signed tokens and two root certificates that are refused.
- Exported functions and their results do not change, and no earlier vector changes.

## Draft 01, eighth snapshot: accuracy of timestamp tokens

- The rule for every deadline comparison is now complete. The latest time of a token is `genTime` plus its accuracy, exact to one microsecond, and it must be before the deadline.
- A caller that read an absent accuracy as zero must change: such a token does not keep a signature countable, unless the relying party has configured an accuracy for that TSA. A configured value does not replace an accuracy that the token states.
- `vectors/timestamp-accuracy.json` is new: thirteen cases with the result of each, and six refused tokens with the error of each.
- Exported functions and their results do not change.

## Draft 01, seventh snapshot: stored proof older than the accepted checkpoint

- `verifySyntheticOlderLogProof` is new. It verifies a stored log proof whose checkpoint is smaller than the checkpoint that the caller has accepted since. The caller passes the consistency path between the two as a separate argument and the accepted checkpoint as `acceptedCheckpointNoteBytes` in the policy.
- The result does not update the accepted checkpoint. It has its own field names, `checkpointSize` and `acceptedSize`, not `previousSize` and `currentSize`.
- `verifySyntheticTiledLogProof`, its results and errors, and the artifact format do not change.
- `vectors/log-older-proof.json` is new: seven accepted and fourteen rejected cases with the error of each.

## Draft 01, sixth snapshot: logs with more than 255 entries

- `verifySyntheticTiledLogProof` now accepts checkpoints of more than 255 entries, up to the safe-integer range; they were rejected before. The bundle and the tile are those that hold the entry, and the tile can be full. Results and errors for smaller trees do not change.
- The artifact format keeps its name, fields and limit of 131072 bytes. A stored proof does not change, but a proof with long entries can exceed the limit.
- The error for an unsupported size is now "Checkpoint size must be a positive safe integer".
- `vectors/log-larger-tree.json` is new: seven accepted proofs and eleven rejected changes with the error of each.

## Draft 01, fifth snapshot: accepted checkpoint of the same size

- `verifySyntheticTiledLogProof` now accepts a previous checkpoint of the same size as the current one when both roots are equal and the consistency path is empty; such input was rejected before. Results for a smaller previous checkpoint do not change.
- Acceptance no longer shows that the log has grown. A caller that needs growth or a newer time must compare `previousSize` with `currentSize`, and `previousCheckpointTimestamp` with `checkpointTimestamp`.
- The ML-DSA-87 time order rule applies only to a smaller previous checkpoint, and the size error is now "Previous checkpoint is larger than the current checkpoint".
- `vectors/log-equal-size-checkpoint.json` is new: ten cases with the result or the error of each.

## Draft 01, fourth snapshot: change of a log to ML-DSA-87

- `vectors/log-signature-transition.json` is new: eight cases of an external log that changes from Ed25519 to ML-DSA-87, with the result of each verification step and the error of each rejection.
- A stored proof continues across the change only through one checkpoint with both signatures, which the log signs before it signs a larger tree; the caller runs one verification with each policy.
- The `ml-dsa-87` policy is now documented for an external log that has moved to ML-DSA-87 as well; exported functions and their results do not change.

## Draft 01, third snapshot: renewal of an RSA timestamp token

- `vectors/first-token-renewal.json` is new: ML-DSA-87 RFC 3161 tokens over an outer snapshot that holds an RSA timestamp token, with nine cases that state whether that token still counts after the tier B deadline, by default 2027-03-15T00:00:00Z.
- A caller that preserves an outer snapshot must renew its RSA token before that deadline and inside the TSA certificate validity, over the exact snapshot and the RSA root certificate; the existing RSA second token is not a renewal.
- Exported functions and their results do not change.

## Draft 01, second snapshot: external-log checkpoint coverage

- `vectors/log-checkpoint-coverage.json` is new: ML-DSA-87 RFC 3161 tokens over records of the external-log Ed25519 checkpoints, with 12 cases that state which checkpoint signature still counts after the tier A deadline.
- A caller that preserves an external-log proof must also cover the previous checkpoint and the log key, because the proof artifact holds neither; `draft.md` gives the checks for each signature.
- `classicalSignatures` is now documented to list the previous checkpoint before the current one; exported functions and their results do not change.

## Draft 01 snapshot: ML-DSA-87 checkpoint order

- `verifySyntheticTiledLogProof` with `signatureScheme` set to `ml-dsa-87` now rejects a previous checkpoint whose timestamp is later than that of the current checkpoint; such input was accepted before, equal timestamps are still accepted, and Ed25519 results do not change.
- `vectors/log-ml-dsa-87-checkpoint-rejections.json` is new: 15 rejected checkpoint inputs, each paired with an accepted one, that an independent verifier can run.
- The edition is `draft-01` and the package version is `0.1.0-draft.1`; the pinned source revisions do not change.

## Draft 00 snapshot: first public snapshot

- The edition label restarts at `draft-00` after `draft-17` and `draft-18`, with package version `0.1.0-draft.0`; compare editions by content, not by number.
- `vectors/timestamp-coverage.json` is new: ML-DSA-87 RFC 3161 tokens over the exact operation record, with the four steps a caller takes to keep a listed Ed25519 signature countable after the tier A deadline.
- `sources.json` now also pins the RFC texts behind those tokens; the pinned draft revisions, exported functions and their results are those of `draft-17`.
