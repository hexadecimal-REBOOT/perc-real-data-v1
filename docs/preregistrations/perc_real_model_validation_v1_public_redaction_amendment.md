# PERC Real-Data V1 Public Redaction Amendment

Status: pre-evidence amendment pending fresh adversarial review

This amendment was written before publication, provider contact, model calls,
or campaign evidence. The local source package was not pushed after the privacy
preflight found absolute personal filesystem paths in all 20 operational trace
files.

## Frozen Rule

Before an operational trace is hashed or projected into the curriculum, the
compiler recursively replaces every string occurrence matching:

```text
/Users/<one path segment>/Desktop/dev
```

with:

```text
/workspace
```

The replacement is deterministic and idempotent. It applies only to the 20
historical operational trace sources. It does not alter the LongMemEval source,
task labels, answers, expected arms, thresholds, model contract, evaluator, or
claim boundary.

The compiler binds two distinct values per public trace: SHA-256 of the exact
published bytes and SHA-256 of the canonical sanitized semantic projection.
It rejects any published trace that still contains the private path pattern.
Validation commands are hashed only after sanitization. The public-redacted
trace set is therefore the sole canonical source of the amended curriculum;
the pre-amendment private bytes cannot satisfy its raw-source bindings.

## Measured Delta From The R6 Packet

- Trial count remains 80 with the same 40 positive and 40 negative arms.
- Every trial field other than opaque `command_sha256` values is byte-identical.
- 25 of 89 `command_sha256` fields changed because their source commands
  contained the redacted absolute prefix.
- Old curriculum SHA-256:
  `892321fe3551d4740650a7ea9cafc380521aabd7e6b8f1bec08aa63068e86be3`.
- Amended curriculum SHA-256:
  `226ab99a7fff379ddc7a9f4d6ffb89f23a736629408d63ea2d5a926a51ee4c3b`.

The changed command digests remain opaque identifiers. No pass/fail label,
question, evidence fact, option, or expected outcome changed.

## Publication Gate

Publication and provider contact remain blocked until:

1. the public checkout contains no personal development path or key-like token;
2. the amended curriculum recompiles byte-identically from the redacted files;
3. the full PERC test suite passes in the public checkout; and
4. a fresh-context adversarial reviewer approves this amendment and the updated
   hashes with zero blocking findings.

R6 remains a historical review of the pre-amendment packet. It is not silently
extended to cover these changes.
