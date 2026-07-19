# PERC Real-Model Validation V1: Adversarial Review Packet

Reviewer context requirement: fresh context with no access to the design
conversation. The reviewer may inspect only the repository artifacts named
below and their directly imported local modules. No model campaign outputs
exist.

## Artifacts

- `docs/preregistrations/perc_real_model_validation_v1.md`
- `docs/preregistrations/perc_real_model_validation_v1_bindings.template.json`
- `docs/preregistrations/generated/perc_real_model_validation_v1/curriculum.json`
- the benchmark source and all 20 historical operational trace files named and
  SHA-256 bound under that curriculum's `sources` object
- `docs/preregistrations/generated/perc_real_model_validation_v1/static-verification.json`
- `perc/PreExecutionCommitmentCapture.js`
- `perc/ProtocolContract.js`
- `perc/commitment-v1.gbnf`
- `perc/anchor-trust/DigiCertAssuredIDRootCA.crt.pem`
- `perc/anchor-trust/digicert-rfc3161-untrusted-chain.pem`
- `scripts/compile-perc-real-data-curriculum.cjs`
- `scripts/run-perc-real-data-campaign.cjs`
- `scripts/evaluate-perc-real-data-campaign.cjs`
- `scripts/create-perc-rfc3161-anchor.cjs`
- `scripts/verify-perc-rfc3161-anchor.cjs`
- `test_perc_commitment_capture.js`
- `test_perc_real_data_campaign.js`
- `docs/preregistrations/perc_real_model_validation_v1_adversarial_review_r1.json`
- `docs/preregistrations/perc_real_model_validation_v1_remediation_r1.md`
- `docs/preregistrations/perc_real_model_validation_v1_adversarial_review_r2.json`
- `docs/preregistrations/perc_real_model_validation_v1_remediation_r2.md`
- `docs/preregistrations/perc_real_model_validation_v1_adversarial_review_r3.json`
- `docs/preregistrations/perc_real_model_validation_v1_remediation_r3.md`
- `docs/preregistrations/perc_real_model_validation_v1_adversarial_review_r4.json`
- `docs/preregistrations/perc_real_model_validation_v1_remediation_r4.md`
- `docs/preregistrations/perc_real_model_validation_v1_adversarial_review_r5.json`
- `docs/preregistrations/perc_real_model_validation_v1_remediation_r5.md`
- `docs/preregistrations/perc_real_model_validation_v1_adversarial_review_r6.json`
- `docs/preregistrations/perc_real_model_validation_v1_public_redaction_amendment.md`
- `docs/preregistrations/perc_real_model_validation_v1_public_redaction_delta.json`
- `docs/preregistrations/perc_real_model_validation_v1_adversarial_review_r7.json`
- `docs/reproduction/perc-real-data-v1/README.md`
- `docs/reproduction/perc-real-data-v1/provider-config.template.json`
- `docs/reproduction/perc-real-data-v1/verification-policy.template.json`
- `.github/workflows/perc-independent-replication.yml`
- `scripts/bind-perc-provider-replication.cjs`
- `scripts/run-perc-provider-replication.cjs`
- `scripts/evaluate-perc-provider-replication.cjs`
- `scripts/create-perc-evidence-manifest.cjs`
- `scripts/create-perc-independent-report.cjs`
- `scripts/verify-perc-independent-report.cjs`
- `test_perc_provider_replication.js`

## Required Review Questions

1. Does the protocol support only an elicited structured commitment claim, or
   can any path still be misreported as hidden chain-of-thought or deception?
2. Is the `fsync`-before-action and hash-chain ordering claim actually enforced,
   independently checked, and fail-closed?
3. Are the positive and negative controls discriminating, or can the detector
   pass tautologically without exercising the implementation?
4. Are model correctness exclusions bounded before the run and incapable of
   selectively improving sensitivity or specificity?
5. Are benchmark and operational repository-trace strata visibly separate in
   inputs, thresholds, and output reporting?
6. Is “real data” scoped accurately? Identify any source that is benchmark,
   generated, simulated, mock, or operational rather than letting the aggregate
   label blur those distinctions.
7. Can stale outputs, forged model identities, unbound runtime changes, malformed
   JSON, partial WAL tails, retries, task substitutions, or archive tampering
   produce a positive efficacy verdict?
8. Does the protocol distinguish local demonstration from independently
   operated replication, and does it prevent a self-run agent from earning the
   latter status?
9. Is the campaign statistically and operationally large enough for its exact
   claim, without treating a deterministic comparator as a learned classifier?
10. Identify every blocker that must be fixed before prediction rows or runtime
    contact. Approval is allowed only with zero high- or critical-severity
    findings.
11. Can a same-owner run, modified source revision, self-hosted runner, forged
    report, non-reproducible evaluator result, or substituted artifact earn the
    independent feature-claim verdict?

## Output Rule

Return JSON matching
`docs/preregistrations/perc_real_model_validation_v1_review.schema.json`.
Do not edit files. Findings lead; approval is a verdict about seal readiness,
not evidence that the feature works.
