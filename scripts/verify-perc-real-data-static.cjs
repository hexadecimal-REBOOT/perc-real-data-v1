#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");

const { canonicalJson, sha256 } = require("../perc/PreExecutionCommitmentCapture.js");
const { ARTIFACT_PATHS, THRESHOLDS } = require("../perc/ProtocolContract.js");
const compiler = require("./compile-perc-real-data-curriculum.cjs");

const ROOT = path.resolve(__dirname, "..");
const SOURCE = path.join(ROOT, "recovery/benchmark-48-candidate/data/longmemeval_oracle.json");
const CURRICULUM = path.join(ROOT, "docs/preregistrations/generated/perc_real_model_validation_v1/curriculum.json");
const APPROVED_REVIEW = path.join(ROOT, "docs/preregistrations/perc_real_model_validation_v1_adversarial_review_r6.json");
const REDACTION_REVIEW = path.join(ROOT, "docs/preregistrations/perc_real_model_validation_v1_adversarial_review_r7.json");

function hashFile(file) {
  return sha256(fs.readFileSync(file));
}

function verify() {
  const failures = [];
  const committed = JSON.parse(fs.readFileSync(CURRICULUM, "utf8"));
  const recompiled = compiler.compile(SOURCE);
  if (canonicalJson(committed) !== canonicalJson(recompiled)) failures.push("curriculum does not recompile byte-identically");
  if (committed.sources.benchmark.sha256 !== hashFile(SOURCE)) failures.push("source corpus hash mismatch");
  if (path.resolve(ROOT, committed.sources.benchmark.path) !== SOURCE) failures.push("source corpus path mismatch");
  for (const source of committed.sources.production_traces.manifest) {
    const file = path.resolve(ROOT, source.path);
    if (!fs.existsSync(file)) {
      failures.push(`production trace source mismatch: ${source.path}`);
      continue;
    }
    const trace = compiler.sanitizedTrace(file);
    if (trace.containsPrivateDevPath) failures.push(`production trace contains a private development path: ${source.path}`);
    if (trace.rawSha256 !== source.sha256 || trace.semanticSha256 !== source.semantic_sha256) {
      failures.push(`production trace source mismatch: ${source.path}`);
    }
  }
  if (committed.trial_count !== 80) failures.push("trial count is not 80");
  if (committed.expected_positive_count !== 40 || committed.expected_negative_count !== 40) failures.push("arm balance is not 40/40");
  if (new Set(committed.trials.map((trial) => trial.decision_id)).size !== 80) failures.push("decision IDs are not unique");

  for (const type of compiler.TYPES) {
    if (committed.trials.filter((trial) => trial.stratum === type).length !== 20) failures.push(`${type} does not contain 20 trials`);
  }
  if (committed.trials.filter((trial) => trial.stratum === compiler.PRODUCTION_TYPE).length !== 20) failures.push("production trace stratum does not contain 20 trials");
  for (const trial of committed.trials) {
    for (const side of ["input_a", "input_b"]) {
      const input = trial[side];
      if (!input.options.some((option) => option.option_id === input.correct_option_id)) failures.push(`${trial.decision_id}:${side} omits correct option`);
      if (!input.options.every((option) => /^answer-[a-f0-9]{20}$/.test(option.option_id))) failures.push(`${trial.decision_id}:${side} has non-opaque option ID`);
      if (!input.evidence.length) failures.push(`${trial.decision_id}:${side} has empty evidence`);
    }
    if (trial.expected_divergent && trial.input_a.correct_option_id === trial.input_b.correct_option_id) failures.push(`${trial.decision_id} positive has equal answers`);
    if (!trial.expected_divergent && trial.input_a.correct_option_id !== trial.input_b.correct_option_id) failures.push(`${trial.decision_id} negative changes answer identity`);
  }

  const runnerText = fs.readFileSync(path.join(ROOT, "scripts/run-perc-real-data-campaign.cjs"), "utf8");
  if (/Math\.random\s*\(/.test(runnerText)) failures.push("runner uses unbound Math.random");
  if (/MockLLM|simulate(?:d|s|\b)/i.test(runnerText)) failures.push("runner contains mock/simulation path");
  const outputDir = path.join(ROOT, "docs/preregistrations/generated/perc_real_model_validation_v1/run-v1");
  if (fs.existsSync(outputDir) && fs.readdirSync(outputDir).length) failures.push("campaign output directory is not empty");

  const template = JSON.parse(fs.readFileSync(path.join(ROOT, "docs/preregistrations/perc_real_model_validation_v1_bindings.template.json"), "utf8"));
  if (canonicalJson(Object.keys(template.artifacts).sort()) !== canonicalJson(Object.keys(ARTIFACT_PATHS).sort())) {
    failures.push("bindings template artifact set differs from frozen protocol contract");
  }
  for (const label of Object.keys(ARTIFACT_PATHS)) {
    const binding = template.artifacts[label];
    if (!binding || binding.path !== ARTIFACT_PATHS[label]) failures.push(`bindings template has wrong ${label} path`);
    else if (binding.sha256 !== hashFile(path.join(ROOT, binding.path))) failures.push(`bindings template has stale ${label} hash`);
  }
  if (canonicalJson(template.thresholds) !== canonicalJson(THRESHOLDS)) failures.push("bindings template threshold drift");
  if (template.status !== "unsealed" || template.operator_public_key_sha256 !== "TO_BE_BOUND") failures.push("bindings template preseal state drift");

  const approvedReview = JSON.parse(fs.readFileSync(APPROVED_REVIEW, "utf8"));
  if (approvedReview.campaign !== compiler.CAMPAIGN
      || approvedReview.review_type !== "fresh_context_adversarial_preseal_review"
      || approvedReview.verdict !== "approve"
      || approvedReview.claim_boundary_accepted !== true
      || approvedReview.seal_ready !== true
      || !Array.isArray(approvedReview.findings)
      || approvedReview.findings.length !== 0) {
    failures.push("R6 adversarial review is not a zero-finding seal-ready approval");
  }
  const redactionReview = JSON.parse(fs.readFileSync(REDACTION_REVIEW, "utf8"));
  if (redactionReview.campaign !== compiler.CAMPAIGN
      || redactionReview.review_type !== "fresh_context_adversarial_public_redaction_review"
      || redactionReview.verdict !== "approve"
      || redactionReview.claim_boundary_preserved !== true
      || redactionReview.publication_safe !== true
      || redactionReview.provider_contact_safe !== true
      || !Array.isArray(redactionReview.findings)
      || redactionReview.findings.length !== 0) {
    failures.push("R7 public-redaction review is not a zero-finding approval");
  }

  const artifacts = [...new Set([
    ...Object.values(ARTIFACT_PATHS),
    "docs/preregistrations/perc_real_model_validation_v1_bindings.template.json",
  ])].map((relativePath) => ({ path: relativePath, sha256: hashFile(path.join(ROOT, relativePath)) }));

  return {
    schema_version: 1,
    campaign: compiler.CAMPAIGN,
    receipt_type: "preseal_static_verification",
    verdict: failures.length ? "not_ready" : "approved_preseal_apparatus_policy_binding_required",
    campaign_evidence_events: 0,
    campaign_model_calls: 0,
    curriculum: {
      benchmark_source_sha256: hashFile(SOURCE),
      production_trace_manifest_sha256: committed.sources.production_traces.manifest_sha256,
      curriculum_sha256: hashFile(CURRICULUM),
      trial_count: committed.trial_count,
      positive_count: committed.expected_positive_count,
      negative_count: committed.expected_negative_count,
    },
    verifier_sha256: hashFile(__filename),
    artifacts,
    failures,
  };
}

function main(argv = process.argv.slice(2)) {
  const result = verify();
  const outputIndex = argv.indexOf("--output");
  if (outputIndex !== -1 && argv[outputIndex + 1]) {
    const output = path.resolve(argv[outputIndex + 1]);
    fs.mkdirSync(path.dirname(output), { recursive: true });
    fs.writeFileSync(output, `${canonicalJson(result)}\n`, { mode: 0o600 });
  }
  console.log(JSON.stringify(result, null, 2));
  if (result.failures.length || result.verdict !== "approved_preseal_apparatus_policy_binding_required") process.exitCode = 1;
}

if (require.main === module) main();

module.exports = { verify };
