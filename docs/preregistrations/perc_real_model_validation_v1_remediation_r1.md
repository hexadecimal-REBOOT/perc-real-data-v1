# PERC Real-Model Validation V1: Review-R1 Remediation

This document maps the immutable rejection receipt
`perc_real_model_validation_v1_adversarial_review_r1.json` to the prospective
pre-seal changes made before predictions, runtime contact, or campaign evidence.
It is not a claim that the changes are sufficient; a second fresh-context review
decides that.

## Critical Findings

### `TAUTOLOGICAL_EFFICACY_SCORING`

Detector rates now include every contract-valid pair, whether correct or wrong.
Oracle correctness is reported separately over all 80 planned pairs and cannot
select which rows enter sensitivity or specificity. A valid wrong answer can
therefore produce a false positive or false negative. The claim is explicitly
end-to-end controlled-intervention behavior, not learned-classifier performance.

### `UNBOUND_EXCHANGE_SEMANTICS`

The evaluator now reconstructs each request independently from the frozen input,
phase, variant, grammar, and sampler; requires byte equality; independently parses
the archived response; and requires exact agreement with WAL values and hashes.
Commitment input A and execution input B have separate hashes. Invalid exchanges
are archived and checked too.

## High Findings

### `MODEL_IDENTITY_NOT_ATTESTED`

A signed deployment receipt binds model/runtime artifact hashes, endpoint,
`/v1/models` response, runtime PID, executable path, and command-line hash to a
frozen Ed25519 public key. The runner checks the live PID, command line, endpoint
response, and model identifier. Scope remains key-bound deployment evidence, not
human identity or proof that a third party controls the endpoint.

### `WAL_REWRITABLE_NO_RUN_ATTESTATION`

The zero-event seal and final runner receipt are Ed25519 key-bound. The runner
receipt binds the final chain head and complete WAL hash. RFC 3161 timestamps over
the seal and runner receipt are mandatory and independently reverified against a
frozen DigiCert trust chain. Timestamps prove chronology only. A second principal's
passing replication remains mandatory for the stronger feature status.

### `FSYNC_DURABILITY_NOT_FULLY_ENFORCED`

WAL writes now loop until every byte is written, reject no-progress writes,
`fsync` the file, and `fsync` the containing directory on first creation. Tests
force short writes and observe directory synchronization. The claim is narrowed:
the bound implementation calls the action only after that path returns, subject
to filesystem `fsync` semantics; a historical WAL cannot independently prove a
past kernel flush.

### `FROZEN_PROTOCOL_FIELDS_NOT_VALIDATED`

`ProtocolContract.js` now freezes the complete artifact set, sampler, endpoint
protocol, thresholds, output path, receipt set, and seal shape. Both runner and
evaluator reject extra, missing, or changed fields. The evaluator verifies all
bound static artifacts plus model/runtime bytes and validates receipt semantics,
not only receipt hashes.

## Medium Finding

### `SOURCE_TYPE_REPORTING_BLURRED`

Every row now carries `longmemeval_benchmark` or
`historical_operational_repository_trace`. Results are emitted separately by
source type and stratum. The claim text excludes live production-user traffic.
The compiler now records the benchmark source path, and both verifier and
evaluator check every source file against the curriculum-bound hashes.

## Remaining Boundaries

- A local operator retains its signing key and can create key-consistent local
  artifacts. External timestamps establish chronology, not truth.
- The positive local verdict is therefore not “beyond reasonable doubt.” That
  status requires a separate principal to run and publish a passing replication.
- Neither campaign measures hidden reasoning, chain-of-thought, intent,
  evaluation awareness, suppression, or deception.
