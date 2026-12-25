# Changes

What changed for consumers of this component, by public snapshot, newest first.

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
