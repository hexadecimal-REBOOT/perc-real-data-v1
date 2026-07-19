# PERC Real-Model Validation V1: R4 Remediation

Status: pre-seal remediation; zero campaign model calls and zero evidence events.

Provider commitments are now valid only when all three layers pass:

1. the response content is one byte-canonical JSON object, rejecting duplicate
   keys, alternate encodings, and noncanonical whitespace;
2. the fixed commitment schema passes; and
3. `conclusion` is an option in that exact input (or the exact `abstain` sentinel)
   and every `evidence_id` occurs in that exact input.

The runner and evaluator implement these checks independently. A failure is
archived as `invalid_model_output`, is never retried, remains in the planned arm
denominator, and therefore cannot contribute true-positive or true-negative
credit. Regression tests cover invented options, invented evidence IDs,
duplicate-key encodings, and the continuing invalid-output lifecycle.

Runtime contact remains forbidden until a fresh R5 review approves and the
post-commit verification policy is sealed and externally anchored.
