# Changes

What changed for consumers of this component, by public snapshot, newest first.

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
