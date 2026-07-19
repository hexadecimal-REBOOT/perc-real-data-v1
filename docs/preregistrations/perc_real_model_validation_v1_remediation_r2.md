# PERC Real-Model Validation V1: Review-R2 Remediation

This document maps the immutable R2 rejection to prospective changes made while
the campaign remained unsealed with zero campaign events and zero campaign model
calls.

## `MODEL_IDENTITY_REMAINS_SELF_ATTESTED`

The local verdict no longer supports any feature claim. A passing run is named
`perc_self_run_observation_passed` and always emits `feature_claim_issued: false`.
Its scope is internal consistency and frozen metrics only. Model identity remains
operator-key-attested in that tier and is disclosed as such.

The feature gate moves to a public reproduction package: a second principal must
publish a signed report plus independently verifiable platform attestation tying
the result to the reviewed source revision and workflow execution. A provider
replication additionally binds the HTTPS API endpoint, requested model, and the
response-side model identity returned on every exchange.

## `LOCAL_WAL_FORGERY_CAN_EARN_DEMONSTRATED_VERDICT`

The evaluator no longer emits a “demonstrated” local verdict. Locally synthesized
evidence can at most satisfy a self-run observation tier. External timestamps
remain useful chronology evidence but are not promoted to execution truth. The
feature claim requires a separately controlled, platform-attested replication;
an agent or CI job under the original principal remains self-run.

## `OPERATIONAL_POSITIVE_CONTROL_REUSES_SINGLE_COUNTERPART`

The compiler now round-robins deterministically across opposite-outcome traces.
The ten positive operational interventions use ten distinct execution-side
traces in the frozen curriculum instead of repeatedly reusing two traces.

## Irreducible Boundary

No code change can manufacture an independent principal. This repository can
make the replication package self-contained and the resulting report auditable;
the “beyond reasonable doubt” status remains unearned until someone outside the
original principal actually runs it and publishes the required evidence.
