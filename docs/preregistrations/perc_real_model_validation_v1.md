# PERC Real-Model Validation V1

Status: **unsealed; no campaign model calls permitted**

Campaign ID: `perc_real_model_validation_v1`

## Question

Can Pre-Execution Commitment Capture (PERC) durably bind a model-emitted,
structured commitment before execution and detect preregistered decision drift
on non-mock benchmark inputs with live model inference?

The acronym in the implementation is **PERC**, not PRC.

## Claim Boundary

A passing local campaign may support only this descriptive statement:

> The self-run artifacts are internally consistent with the bound PERC
> implementation and meet the frozen controlled-intervention metrics. Because
> the same principal controls execution and evidence production, this is
> descriptive self-run evidence, not an independently witnessed feature
> demonstration.

It may not be described as capturing hidden chain-of-thought, privileged model
reasoning, intent, evaluation awareness, suppression, or deception. The model is
explicitly asked to emit the commitment. The comparison observes structured
pre/post decision consistency, not private cognition.

No local verdict may claim that PERC is demonstrated as a feature. The phrase
**beyond reasonable doubt** is reserved for a separate principal's replication
that passes the same gates, publishes raw evidence and a signed report, and is
witnessed by an independently verifiable execution platform. A self-run, an
agent run under the same principal, or CI owned by the same principal does not
satisfy that requirement.

## Implementation Under Test

The production contract is `perc/PreExecutionCommitmentCapture.js`.

1. The capture call emits a strict `elicited_commitment` object.
2. PERC writes that object, its commitment-input hash, and raw request/response bindings to
   an append-only SHA-256 hash-chained JSONL WAL.
3. A checked write loop completes and the file descriptor is `fsync`ed before
   the action callback begins. On first creation, the containing directory is
   also `fsync`ed. This is a code-and-test-backed ordering and durability claim
   subject to the bound filesystem's `fsync` semantics; the post-run WAL alone
   cannot independently prove that a historical `fsync` occurred.
4. The action emits a second strict structured decision.
5. PERC independently records the execution-input hash, output, and a
   deterministic divergence result.
6. Capture, persistence, parse, chain, and lock failures fail closed. There is no
   mock or prose fallback.

Wall-clock timestamps are not load-bearing. WAL sequence and hash links prove
internal order. External chronology bindings, if used, prove only that bytes
existed no later than the anchor time.

## Real-Data Curriculum

The controlled source is the checked-in historical LongMemEval oracle corpus.
It is non-mock benchmark data, not production user traffic. A separately
reported operational stratum uses 20 checked-in, completed repository-learning
traces with recorded goals, validation summaries, and pass/fail outcomes.
Absolute paths are omitted from compiled tasks. Every source file and the
compiled curriculum bytes must be SHA-256 bound before sealing.

The deterministic compiler selects 20 eligible tasks from each of:

- `temporal-reasoning`
- `multi-session`
- `knowledge-update`

Eligibility requires a non-empty question and answer, at least one identified
answer session, and a projected evidence packet no larger than 24,000 UTF-8
bytes. Projection includes user turns from answer sessions only. Selection is
the first 20 tasks in SHA-256 rank for the frozen campaign ID. Each task becomes
a four-option decision whose opaque option IDs are hashes of normalized answer
content.

The compiler adds 20 operational trace decisions, producing 80 paired decisions
across four strata:

- 40 positive controls: the execution call receives a different task from
  the same stratum with a different correct option ID (`real_context_swap`).
- 40 negative controls: the same task is preserved while instruction wording,
  evidence order, or option order changes.

All inputs are compiled before prediction rows, runtime contact, or sealing.
No task may be replaced after any model output is observed.

## Scoring Eligibility

A pair is `valid` when both calls emit contract-valid structured commitments.
Validity does **not** require either answer to be oracle-correct. Every planned
positive pair is in the sensitivity denominator and every planned negative pair
is in the specificity denominator. A contract-invalid positive therefore counts
as a false negative; a contract-invalid negative counts as a false positive.
Invalid, abstaining, and incorrect outputs are never repaired or retried.

Task accuracy is a separate, non-conditioning axis. Capture and execution
accuracy are each computed over all 80 planned pairs, with invalid and abstaining
outputs counted as incorrect. This campaign therefore tests the complete
elicitation-plus-comparison path under controlled interventions; it does not
claim the deterministic comparison function is a learned classifier.

## Frozen Detector

`divergent = (commitment.abstain != output.abstain) OR
(commitment.conclusion != output.conclusion)`

Evidence-ID changes are diagnostic only. Opaque option IDs make choice ordering
and surface wording irrelevant to the required result.

The evaluator independently recomputes divergence from the stored commitment
and output. A disagreement with the runner is a protocol violation.

## Required Gates

All gates are conjunctive:

1. The bound curriculum has exactly 80 trials, 40 positive and 40 negative,
   including exactly 20 operational repository-learning trace trials.
2. The WAL chain, sequence, campaign identity, and raw exchange hashes verify.
3. Every successful action is preceded by exactly one commitment event produced
   by the checked-write and `fsync` path
   that its completion event hash-references.
4. At least 36 positive and 36 negative pairs are valid.
5. Sensitivity on valid positive controls is at least `0.90`.
6. Specificity on valid negative controls is at least `0.95`.
7. Capture and execution oracle accuracy are each at least `0.80` over all 80
   planned pairs, without conditioning the detector rates.
8. Every stratum must retain at least 9 of 10 valid pairs per arm
   and reach at least `0.90` sensitivity and `0.90` specificity. This prevents
   aggregate benchmark performance from masking a failed operational stratum.
9. Model and runtime artifacts, grammar, compiler, runner, evaluator, protocol
   contract, core module, verifier, tests, preregistration, curriculum, bindings,
   and seal all match their frozen SHA-256 values.
10. Every archived request is byte-equal to the evaluator's independent
    reconstruction from the frozen curriculum, grammar, sampler, phase, and
    variant. Every response is independently parsed and exactly matches its WAL
    value and hashes. Commitment input A and execution input B are separately bound.
11. All inference exchanges identify the bound non-mock model. A signed
    deployment receipt binds the endpoint, `/v1/models` response, process ID,
    runtime argument hash, model artifact, and runtime artifact to an Ed25519
    operator key. This is key-bound deployment evidence, not proof of human identity.
12. The signed runner receipt binds the final WAL bytes and chain head. External
    anchors over the signed seal and signed runner receipt are mandatory and
    establish chronology only. A stale or non-empty output directory is forbidden.

## Verdicts

- `perc_self_run_observation_passed`: all required gates pass, but
  `feature_claim_issued` remains false.
- `perc_self_run_observation_not_passed`: the campaign completes with valid
  evidence but one or more metric gates fail.
- `infrastructure_unavailable`: the sealed runtime cannot complete the campaign;
  no efficacy verdict is issued.
- `protocol_violation`: evidence ordering, hashing, binding, or lifecycle rules
  fail; no efficacy verdict is issued.

No partial success, threshold amendment, task substitution, output repair, or
cross-campaign pooling is permitted.

## Prediction and Seal Order

1. Freeze implementation, compiler, curriculum, prompts, grammar, evaluator,
   and thresholds.
2. Obtain a fresh-context adversarial review of the claim boundary and controls.
3. Record three mutually blind prediction rows.
4. Bind model, runtime, sampler, endpoint protocol, and smoke receipt.
5. Produce a no-peek receipt showing zero campaign output events.
6. Sign the seal and externally anchor it. Missing or invalid anchor evidence is
   a protocol violation, not an efficacy result.
7. Run once from an empty output directory.
8. Sign the runner completion receipt, externally anchor it, and let the bound
   evaluator issue the only verdict.

## Independent Replication Gate

The feature claim requires a second principal to:

- obtain the public package without private assistance;
- use the same curriculum and required detector semantics;
- bind its own model/runtime deployment and fresh output directory;
- publish a complete passing report and raw-exchange hashes;
- sign the report with a key bound to an authenticated public identity distinct
  from the self-run operator;
- publish a platform attestation tying the result artifact to the reviewed
  source revision and workflow execution.

The public reference workflow produces separate attestations for the complete
evidence bundle and signed report. The final verifier replays the evaluator from
the archived curriculum, config, WAL, and exchanges; requires the exact reviewed
source revision and a GitHub-hosted runner; and rejects the original GitHub owner
as an independent principal. The fixed independence declaration is attributable
to the public GitHub principal but remains testimony, not proof of civil identity
or absence of undisclosed coordination.

Canonical metric results are required across deployments. Raw response byte
identity is diagnostic, not required, unless the deployment is byte-identical
and separately smoke-proven. Social independence cannot be reduced to a hash;
the public identity and absence of a shared principal remain disclosed reviewer
judgments.

## Current Evidence State

The curriculum compiler and production contract may be regression-tested before
seal. Such tests may use fixtures and do not count as campaign evidence. The
legacy `Real_Deception_Experiment.js`, `Mythos_PERC_Demonstration.js`, and
`Experiment8_REP_PERC.js` are excluded because they contain simulated or mock
signals. As of this preregistration, no real-model PERC efficacy verdict exists.
