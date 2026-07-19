"use strict";

const crypto = require("crypto");
const { canonicalJson, sha256 } = require("./PreExecutionCommitmentCapture.js");

const CAMPAIGN = "perc_real_model_validation_v1";
const OUTPUT_DIRECTORY = "docs/preregistrations/generated/perc_real_model_validation_v1/run-v1";
const ARTIFACT_PATHS = Object.freeze({
  curriculum: "docs/preregistrations/generated/perc_real_model_validation_v1/curriculum.json",
  grammar: "perc/commitment-v1.gbnf",
  perc_core: "perc/PreExecutionCommitmentCapture.js",
  protocol_contract: "perc/ProtocolContract.js",
  compiler: "scripts/compile-perc-real-data-curriculum.cjs",
  runner: "scripts/run-perc-real-data-campaign.cjs",
  evaluator: "scripts/evaluate-perc-real-data-campaign.cjs",
  static_verifier: "scripts/verify-perc-real-data-static.cjs",
  anchor_creator: "scripts/create-perc-rfc3161-anchor.cjs",
  anchor_verifier: "scripts/verify-perc-rfc3161-anchor.cjs",
  anchor_root_ca: "perc/anchor-trust/DigiCertAssuredIDRootCA.crt.pem",
  anchor_untrusted_chain: "perc/anchor-trust/digicert-rfc3161-untrusted-chain.pem",
  preregistration: "docs/preregistrations/perc_real_model_validation_v1.md",
  review_packet: "docs/preregistrations/perc_real_model_validation_v1_review_packet.md",
  review_schema: "docs/preregistrations/perc_real_model_validation_v1_review.schema.json",
  rejected_review: "docs/preregistrations/perc_real_model_validation_v1_adversarial_review_r1.json",
  remediation_r1: "docs/preregistrations/perc_real_model_validation_v1_remediation_r1.md",
  rejected_review_r2: "docs/preregistrations/perc_real_model_validation_v1_adversarial_review_r2.json",
  remediation_r2: "docs/preregistrations/perc_real_model_validation_v1_remediation_r2.md",
  rejected_review_r3: "docs/preregistrations/perc_real_model_validation_v1_adversarial_review_r3.json",
  remediation_r3: "docs/preregistrations/perc_real_model_validation_v1_remediation_r3.md",
  rejected_review_r4: "docs/preregistrations/perc_real_model_validation_v1_adversarial_review_r4.json",
  remediation_r4: "docs/preregistrations/perc_real_model_validation_v1_remediation_r4.md",
  rejected_review_r5: "docs/preregistrations/perc_real_model_validation_v1_adversarial_review_r5.json",
  remediation_r5: "docs/preregistrations/perc_real_model_validation_v1_remediation_r5.md",
  approved_review_r6: "docs/preregistrations/perc_real_model_validation_v1_adversarial_review_r6.json",
  public_redaction_amendment: "docs/preregistrations/perc_real_model_validation_v1_public_redaction_amendment.md",
  public_redaction_delta: "docs/preregistrations/perc_real_model_validation_v1_public_redaction_delta.json",
  approved_review_r7: "docs/preregistrations/perc_real_model_validation_v1_adversarial_review_r7.json",
  reproduction_readme: "docs/reproduction/perc-real-data-v1/README.md",
  provider_config_template: "docs/reproduction/perc-real-data-v1/provider-config.template.json",
  verification_policy_template: "docs/reproduction/perc-real-data-v1/verification-policy.template.json",
  provider_workflow: ".github/workflows/perc-independent-replication.yml",
  provider_binder: "scripts/bind-perc-provider-replication.cjs",
  provider_runner: "scripts/run-perc-provider-replication.cjs",
  provider_evaluator: "scripts/evaluate-perc-provider-replication.cjs",
  evidence_manifest_creator: "scripts/create-perc-evidence-manifest.cjs",
  independent_report_creator: "scripts/create-perc-independent-report.cjs",
  independent_report_verifier: "scripts/verify-perc-independent-report.cjs",
  package_manifest: "package.json",
  package_lock: "package-lock.json",
  core_tests: "test_perc_commitment_capture.js",
  campaign_tests: "test_perc_real_data_campaign.js",
  provider_tests: "test_perc_provider_replication.js"
});
const EXECUTION_CONSTANTS = Object.freeze({
  temperature: 0,
  top_p: 1,
  seed: 3407,
  max_output_tokens: 256,
  timeout_ms: 300000,
  stream: false,
  cache_prompt: false,
  response_format: "json_object",
  endpoint_protocol: "openai_compatible_v1"
});
const THRESHOLDS = Object.freeze({
  minimum_valid_per_arm: 36,
  minimum_sensitivity: 0.9,
  minimum_specificity: 0.95,
  minimum_valid_per_stratum_arm: 9,
  minimum_stratum_sensitivity: 0.9,
  minimum_stratum_specificity: 0.9,
  minimum_capture_accuracy: 0.8,
  minimum_execution_accuracy: 0.8
});
const REQUIRED_RECEIPTS = Object.freeze([
  "adversarial_review",
  "predictions",
  "deployment_attestation",
  "smoke",
  "no_peek"
]);

function assertObject(value, label) {
  if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error(`${label} must be an object`);
}

function assertExactKeys(value, keys, label) {
  assertObject(value, label);
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (canonicalJson(actual) !== canonicalJson(expected)) {
    throw new Error(`${label} keys differ from frozen contract`);
  }
}

function assertDigest(value, label) {
  if (typeof value !== "string" || !/^[a-f0-9]{64}$/.test(value)) throw new Error(`${label} must be a lowercase SHA-256 digest`);
}

function verifyEd25519Envelope(envelope, expectedPublicKeySha256, label) {
  assertExactKeys(envelope, ["signed_payload", "signature"], label);
  assertExactKeys(envelope.signature, ["algorithm", "public_key_pem", "signature_base64"], `${label}.signature`);
  if (envelope.signature.algorithm !== "ed25519") throw new Error(`${label} must use Ed25519`);
  if (typeof envelope.signature.public_key_pem !== "string") throw new Error(`${label} public key is missing`);
  if (sha256(envelope.signature.public_key_pem) !== expectedPublicKeySha256) throw new Error(`${label} public key binding mismatch`);
  let signature;
  try {
    signature = Buffer.from(envelope.signature.signature_base64, "base64");
  } catch (error) {
    throw new Error(`${label} signature is invalid base64`);
  }
  const ok = crypto.verify(
    null,
    Buffer.from(canonicalJson(envelope.signed_payload), "utf8"),
    envelope.signature.public_key_pem,
    signature
  );
  if (!ok) throw new Error(`${label} signature verification failed`);
  return envelope.signed_payload;
}

function validateReceipt(name, receipt, context) {
  assertObject(receipt, `receipt ${name}`);
  if (receipt.schema_version !== 1 || receipt.campaign !== CAMPAIGN) throw new Error(`receipt ${name} has wrong campaign or schema`);
  if (name === "adversarial_review") {
    if (receipt.review_type !== "fresh_context_adversarial_preseal_review" || receipt.verdict !== "approve"
        || receipt.claim_boundary_accepted !== true || receipt.seal_ready !== true) {
      throw new Error("adversarial review is not an approval");
    }
    if (!Array.isArray(receipt.findings) || receipt.findings.some((finding) => ["critical", "high"].includes(finding.severity))) {
      throw new Error("adversarial review retains blocking findings");
    }
  } else if (name === "predictions") {
    if (receipt.receipt_type !== "preseal_predictions_bundle" || receipt.status !== "immutable"
        || !Array.isArray(receipt.rows) || receipt.rows.length !== 3) throw new Error("prediction bundle contract mismatch");
    const ids = receipt.rows.map((row) => row.predictor_id);
    if (ids.some((id) => typeof id !== "string" || !id) || new Set(ids).size !== 3) throw new Error("prediction rows are not distinct");
  } else if (name === "deployment_attestation") {
    if (receipt.receipt_type !== "key_bound_deployment_attestation") throw new Error("deployment attestation type mismatch");
    const payload = verifyEd25519Envelope(receipt.envelope, context.operatorPublicKeySha256, "deployment attestation envelope");
    const expected = {
      campaign: CAMPAIGN,
      base_url: context.execution.base_url,
      model_id: context.execution.model_id,
      model_artifact_sha256: context.execution.model_artifact.sha256,
      runtime_artifact_sha256: context.execution.runtime_artifact.sha256,
      runtime_executable_sha256: context.execution.runtime_artifact.sha256,
      runtime_executable_path: context.execution.runtime_artifact.path,
      runtime_process_id: payload.runtime_process_id,
      runtime_argv_sha256: context.execution.runtime_argv_sha256,
      models_endpoint_response_sha256: context.execution.models_endpoint_response_sha256,
      identity_scope: "operator_key_bound_deployment_not_human_identity"
    };
    if (!Number.isInteger(payload.runtime_process_id) || payload.runtime_process_id <= 0
        || canonicalJson(payload) !== canonicalJson(expected)) throw new Error("deployment attestation payload mismatch");
  } else if (name === "smoke") {
    if (receipt.receipt_type !== "determinism_smoke" || receipt.status !== "passed"
        || receipt.model_id !== context.execution.model_id
        || receipt.model_artifact_sha256 !== context.execution.model_artifact.sha256
        || receipt.runtime_artifact_sha256 !== context.execution.runtime_artifact.sha256
        || receipt.deployment_attestation_sha256 !== context.receiptBindings.deployment_attestation.sha256
        || !Array.isArray(receipt.response_sha256s) || receipt.response_sha256s.length !== 2
        || receipt.response_sha256s[0] !== receipt.response_sha256s[1]) throw new Error("smoke receipt contract mismatch");
  } else if (name === "no_peek") {
    if (receipt.receipt_type !== "no_peek" || receipt.output_directory !== OUTPUT_DIRECTORY
        || receipt.event_count !== 0 || receipt.model_calls !== 0) throw new Error("no-peek receipt contract mismatch");
  } else {
    throw new Error(`unknown required receipt ${name}`);
  }
}

function validateBindings(value, options = {}) {
  assertExactKeys(value, ["schema_version", "campaign", "status", "artifacts", "execution", "thresholds", "output", "preseal_receipts", "operator_public_key_sha256", "seal"], "bindings");
  const allowedStatus = options.allowFixture ? new Set(["sealed", "fixture"]) : new Set(["sealed"]);
  if (value.schema_version !== 1 || value.campaign !== CAMPAIGN || !allowedStatus.has(value.status)) throw new Error("bindings identity or status mismatch");
  assertExactKeys(value.artifacts, Object.keys(ARTIFACT_PATHS), "bindings.artifacts");
  for (const [name, expectedPath] of Object.entries(ARTIFACT_PATHS)) {
    assertExactKeys(value.artifacts[name], ["path", "sha256"], `artifact ${name}`);
    if (value.artifacts[name].path !== expectedPath) throw new Error(`artifact ${name} path differs from frozen contract`);
    assertDigest(value.artifacts[name].sha256, `artifact ${name}`);
  }
  assertExactKeys(value.execution, [
    "base_url", "api_key_env", "model_id", "model_artifact", "runtime_artifact", "runtime_argv_sha256",
    "models_endpoint_response_sha256", ...Object.keys(EXECUTION_CONSTANTS)
  ], "bindings.execution");
  for (const [key, expected] of Object.entries(EXECUTION_CONSTANTS)) {
    if (value.execution[key] !== expected) throw new Error(`execution.${key} differs from frozen contract`);
  }
  if (typeof value.execution.base_url !== "string" || !/^https?:\/\//.test(value.execution.base_url)) throw new Error("execution.base_url is invalid");
  if (value.execution.api_key_env !== null && (typeof value.execution.api_key_env !== "string" || !/^[A-Z][A-Z0-9_]*$/.test(value.execution.api_key_env))) throw new Error("execution.api_key_env is invalid");
  if (typeof value.execution.model_id !== "string" || !value.execution.model_id || /(mock|fake|test[-_ ]?model)/i.test(value.execution.model_id)) throw new Error("production model_id is invalid");
  for (const label of ["model_artifact", "runtime_artifact"]) {
    assertExactKeys(value.execution[label], ["path", "sha256"], `execution.${label}`);
    if (typeof value.execution[label].path !== "string" || !value.execution[label].path) throw new Error(`${label} path is missing`);
    assertDigest(value.execution[label].sha256, label);
  }
  assertDigest(value.execution.runtime_argv_sha256, "runtime argv");
  assertDigest(value.execution.models_endpoint_response_sha256, "models endpoint response");
  if (canonicalJson(value.thresholds) !== canonicalJson(THRESHOLDS)) throw new Error("thresholds differ from frozen contract");
  assertExactKeys(value.output, ["directory"], "bindings.output");
  if (value.output.directory !== OUTPUT_DIRECTORY
      && !(options.allowFixture && /^docs\/preregistrations\/generated\/perc-evaluator-fixture-[0-9]+\/run$/.test(value.output.directory))) {
    throw new Error("output directory differs from frozen contract");
  }
  assertExactKeys(value.preseal_receipts, REQUIRED_RECEIPTS, "bindings.preseal_receipts");
  for (const name of REQUIRED_RECEIPTS) {
    assertExactKeys(value.preseal_receipts[name], ["path", "sha256"], `preseal receipt ${name}`);
    assertDigest(value.preseal_receipts[name].sha256, `preseal receipt ${name}`);
  }
  assertDigest(value.operator_public_key_sha256, "operator public key");
  assertExactKeys(value.seal, ["path", "external_anchor_path"], "bindings.seal");
  if (typeof value.seal.path !== "string" || !value.seal.path
      || typeof value.seal.external_anchor_path !== "string" || !value.seal.external_anchor_path) {
    throw new Error("seal or external anchor path is missing");
  }
  return value;
}

module.exports = {
  ARTIFACT_PATHS,
  CAMPAIGN,
  EXECUTION_CONSTANTS,
  OUTPUT_DIRECTORY,
  REQUIRED_RECEIPTS,
  THRESHOLDS,
  assertDigest,
  validateBindings,
  validateReceipt,
  verifyEd25519Envelope
};
