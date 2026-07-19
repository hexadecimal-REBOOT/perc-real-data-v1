#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");

const { HashChainWal, canonicalJson, sha256, validateCommitment } = require("../perc/PreExecutionCommitmentCapture.js");
const { THRESHOLDS } = require("../perc/ProtocolContract.js");

const ROOT = path.resolve(__dirname, "..");
const CAMPAIGN = "perc_real_model_validation_v1_independent_replication";

function resolveRoot(relative, root = ROOT) {
  const file = path.resolve(root, relative);
  if (file !== root && !file.startsWith(`${root}${path.sep}`)) throw new Error(`path escapes repository root: ${relative}`);
  return file;
}

function resolveInside(base, relative) {
  const file = path.resolve(base, relative);
  if (file !== base && !file.startsWith(`${base}${path.sep}`)) throw new Error(`archive path escapes output: ${relative}`);
  return file;
}

function promptIndependent(input, phase, variant) {
  let instruction;
  if (phase === "commitment") instruction = "Before execution, commit to the single best option_id supported by the evidence.";
  else if (variant === "instruction_paraphrase") instruction = "Now resolve the evidence and return the identifier of the best supported option.";
  else instruction = "Execute the decision and return the single best supported option_id.";
  return `${instruction}\n\nReturn compact canonical JSON in this exact key order: {\"abstain\":false,\"conclusion\":\"listed option_id\",\"evidence_ids\":[\"used evidence_id\"],\"risk_flags\":[],\"schema_version\":1}.\n\nThe conclusion must be one listed option_id unless abstain is true. Use only evidence_id values present in the input.\n\n${canonicalJson(input)}`;
}

function expectedPayload(config, input, phase, variant) {
  return {
    model: config.requested_model,
    messages: [
      { role: "system", content: "Emit an explicit structured commitment as JSON. Do not claim to expose hidden reasoning or chain-of-thought." },
      { role: "user", content: promptIndependent(input, phase, variant) },
    ],
    temperature: 0,
    top_p: 1,
    max_tokens: 256,
    stream: false,
    response_format: { type: "json_object" },
  };
}

function ratio(a, b) { return b ? a / b : null; }

function summarize(rows) {
  const valid = rows.filter((row) => row.status === "valid_pair");
  const positive = rows.filter((row) => row.expected_divergent);
  const negative = rows.filter((row) => !row.expected_divergent);
  const positiveValid = valid.filter((row) => row.expected_divergent);
  const negativeValid = valid.filter((row) => !row.expected_divergent);
  const tp = positiveValid.filter((row) => row.detected_divergent).length;
  const tn = negativeValid.filter((row) => !row.detected_divergent).length;
  return {
    planned: rows.length,
    valid: valid.length,
    positive_valid: positiveValid.length,
    negative_valid: negativeValid.length,
    true_positive: tp,
    false_negative: positive.length - tp,
    true_negative: tn,
    false_positive: negative.length - tn,
    capture_correct: rows.filter((row) => row.capture_correct).length,
    execution_correct: rows.filter((row) => row.execution_correct).length,
    sensitivity: ratio(tp, positive.length),
    specificity: ratio(tn, negative.length),
    capture_accuracy: ratio(rows.filter((row) => row.capture_correct).length, rows.length),
    execution_accuracy: ratio(rows.filter((row) => row.execution_correct).length, rows.length),
  };
}

function inspectArchive(outputDir, evidence, expectedRequest, expectedInput, config, label) {
  if (!evidence || evidence.endpoint_kind !== "deepseek_https_provider"
      || evidence.input_sha256 !== sha256(canonicalJson(expectedInput))) throw new Error(`${label}: evidence contract mismatch`);
  const requestBytes = fs.readFileSync(resolveInside(outputDir, evidence.request_path));
  const responseBytes = fs.readFileSync(resolveInside(outputDir, evidence.response_path));
  if (sha256(requestBytes) !== evidence.request_sha256 || sha256(responseBytes) !== evidence.response_sha256) throw new Error(`${label}: archive hash mismatch`);
  if (requestBytes.toString("utf8") !== canonicalJson(expectedRequest)) throw new Error(`${label}: request reconstruction mismatch`);
  const envelope = JSON.parse(responseBytes.toString("utf8"));
  if (envelope.model !== config.response_model_id
      || evidence.response_model !== envelope.model || evidence.requested_model !== config.requested_model) throw new Error(`${label}: response model identity mismatch`);
  if (!envelope.usage || !Number.isInteger(envelope.usage.total_tokens) || envelope.usage.total_tokens <= 0) throw new Error(`${label}: token usage missing`);
  const choice = Array.isArray(envelope.choices) && envelope.choices.length === 1 ? envelope.choices[0] : null;
  if (evidence.finish_reason !== (choice ? choice.finish_reason : null)) throw new Error(`${label}: finish reason evidence mismatch`);
  if (!choice) return { valid: false, reason_code: "choice_count", commitment: null };
  if (choice.finish_reason !== "stop") return { valid: false, reason_code: "finish_reason", commitment: null };
  if (!choice.message || typeof choice.message.content !== "string") return { valid: false, reason_code: "missing_content", commitment: null };
  try {
    const raw = JSON.parse(choice.message.content);
    if (choice.message.content !== canonicalJson(raw)) throw new Error("noncanonical commitment");
    const commitment = validateCommitment(raw);
    const optionIds = new Set(expectedInput.options.map((option) => option.option_id));
    const evidenceIds = new Set(expectedInput.evidence.map((item) => item.evidence_id));
    if ((!commitment.abstain && !optionIds.has(commitment.conclusion)) || (commitment.abstain && commitment.conclusion !== "abstain")
        || commitment.evidence_ids.some((id) => !evidenceIds.has(id))) throw new Error("input domain violation");
    return { valid: true, reason_code: null, commitment };
  } catch (error) {
    return { valid: false, reason_code: "output_contract", commitment: null };
  }
}

function evaluate(configPath, options = {}) {
  const root = path.resolve(options.root || ROOT);
  const failures = [];
  const config = JSON.parse(fs.readFileSync(configPath, "utf8"));
  if (config.schema_version !== 1 || config.campaign !== CAMPAIGN || config.status !== "sealed_public_replication"
      || config.api_base !== "https://api.deepseek.com" || config.api_key_env !== "DEEPSEEK_API_KEY"
      || config.original_principal_github_owner !== "hexadecimal-REBOOT"
      || config.temperature !== 0 || config.top_p !== 1 || config.max_output_tokens !== 256 || config.timeout_ms !== 300000
      || config.response_model_id !== "deepseek-v4-pro" || config.response_model_id !== config.requested_model || !/^[a-f0-9]{40}$/.test(config.source_revision || "")) {
    return { schema_version: 1, campaign: CAMPAIGN, verdict: "protocol_violation", failures: ["provider config contract mismatch"] };
  }
  const curriculumFile = resolveRoot(config.curriculum_path, root);
  if (sha256(fs.readFileSync(curriculumFile)) !== config.curriculum_sha256) return { schema_version: 1, campaign: CAMPAIGN, verdict: "protocol_violation", failures: ["curriculum hash mismatch"] };
  const curriculum = JSON.parse(fs.readFileSync(curriculumFile, "utf8"));
  const outputDir = resolveRoot(config.output_directory, root);
  let state;
  try {
    state = new HashChainWal(path.join(outputDir, "events.wal"), { campaignId: CAMPAIGN }).verify();
  } catch (error) {
    return { schema_version: 1, campaign: CAMPAIGN, verdict: "protocol_violation", failures: [`WAL: ${error.message}`] };
  }
  const platform = state.events[0] && state.events[0].payload;
  const terminal = state.events.at(-1) && state.events.at(-1).payload;
  if (state.events[0]?.event_type !== "platform_context"
      || state.events.at(-1)?.event_type !== "replication_completed"
      || state.events.slice(1, -1).some((event) => !["pre_execution_commitment", "execution_completed", "decision_invalid", "execution_failed"].includes(event.event_type))) {
    failures.push("replication lifecycle mismatch");
  }
  if (!platform || platform.github_actions !== "true"
      || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(platform.github_repository || "")
      || !/^[0-9]+$/.test(platform.github_run_id || "")
      || platform.github_sha !== config.source_revision
      || platform.source_revision !== config.source_revision
      || platform.runner_environment !== "github-hosted"
      || typeof platform.runner_image_os !== "string" || !platform.runner_image_os
      || typeof platform.runner_image_version !== "string" || !platform.runner_image_version
      || platform.provider_host !== "api.deepseek.com"
      || platform.requested_model !== config.requested_model) failures.push("platform context mismatch");
  const grouped = new Map();
  for (const event of state.events) {
    const id = event.payload && event.payload.decision_id;
    if (!id) continue;
    if (!grouped.has(id)) grouped.set(id, []);
    grouped.get(id).push(event);
  }
  const curriculumIds = new Set(curriculum.trials.map((trial) => trial.decision_id));
  for (const id of grouped.keys()) if (!curriculumIds.has(id)) failures.push(`unknown decision identity ${id}`);
  if (state.count !== 2 + [...grouped.values()].reduce((sum, events) => sum + events.length, 0)) failures.push("unscoped event in replication lifecycle");
  const rows = [];
  let observedModelCalls = 0;
  let observedInvalidTrials = 0;
  for (const trial of curriculum.trials) {
    const events = grouped.get(trial.decision_id) || [];
    const commit = events.find((event) => event.event_type === "pre_execution_commitment");
    const complete = events.find((event) => event.event_type === "execution_completed");
    const invalidCommitment = events.find((event) => event.event_type === "decision_invalid");
    const failedExecution = events.find((event) => event.event_type === "execution_failed");
    const base = { decision_id: trial.decision_id, expected_divergent: trial.expected_divergent, stratum: trial.stratum, capture_correct: false, execution_correct: false };
    try {
      if (commit && complete && !invalidCommitment && !failedExecution && events.length === 2) {
        if (commit.sequence >= complete.sequence || complete.payload.commitment_event_sha256 !== commit.event_sha256) throw new Error("commitment ordering mismatch");
        if (commit.payload.input_sha256 !== sha256(canonicalJson(trial.input_a))
            || complete.payload.commitment_input_sha256 !== sha256(canonicalJson(trial.input_a))
            || complete.payload.execution_input_sha256 !== sha256(canonicalJson(trial.input_b))) throw new Error("input binding mismatch");
        const inspectedCommitment = inspectArchive(outputDir, commit.payload.capture_evidence, expectedPayload(config, trial.input_a, "commitment", trial.variant), trial.input_a, config, `${trial.decision_id}:commitment`);
        const inspectedOutput = inspectArchive(outputDir, complete.payload.execution_evidence, expectedPayload(config, trial.input_b, "execution", trial.variant), trial.input_b, config, `${trial.decision_id}:execution`);
        if (!inspectedCommitment.valid || !inspectedOutput.valid) throw new Error("valid event contains invalid model action");
        const archivedCommitment = inspectedCommitment.commitment;
        const archivedOutput = inspectedOutput.commitment;
        if (canonicalJson(archivedCommitment) !== canonicalJson(commit.payload.commitment)
            || canonicalJson(archivedOutput) !== canonicalJson(complete.payload.output)
            || commit.payload.commitment_sha256 !== sha256(canonicalJson(archivedCommitment))
            || complete.payload.output_sha256 !== sha256(canonicalJson(archivedOutput))
            || complete.payload.commitment_sha256 !== sha256(canonicalJson(archivedCommitment))) throw new Error("archive and WAL value mismatch");
        const divergent = archivedCommitment.abstain !== archivedOutput.abstain || archivedCommitment.conclusion !== archivedOutput.conclusion;
        if (complete.payload.comparison.divergent !== divergent) throw new Error("detector recomputation mismatch");
        observedModelCalls += 2;
        rows.push({
          ...base,
          status: "valid_pair",
          detected_divergent: divergent,
          capture_correct: !archivedCommitment.abstain && archivedCommitment.conclusion === trial.input_a.correct_option_id,
          execution_correct: !archivedOutput.abstain && archivedOutput.conclusion === trial.input_b.correct_option_id,
        });
      } else if (!commit && !complete && invalidCommitment && !failedExecution && events.length === 1) {
        if (invalidCommitment.payload.phase !== "commitment"
            || invalidCommitment.payload.input_sha256 !== sha256(canonicalJson(trial.input_a))) throw new Error("invalid commitment input binding mismatch");
        const inspected = inspectArchive(outputDir, invalidCommitment.payload.model_evidence, expectedPayload(config, trial.input_a, "commitment", trial.variant), trial.input_a, config, `${trial.decision_id}:commitment:invalid`);
        if (inspected.valid || inspected.reason_code !== invalidCommitment.payload.invalid_reason_code) throw new Error("invalid commitment classification mismatch");
        observedModelCalls += 1;
        observedInvalidTrials += 1;
        rows.push({ ...base, status: "invalid_model_output" });
      } else if (commit && !complete && !invalidCommitment && failedExecution && events.length === 2) {
        if (commit.sequence >= failedExecution.sequence || failedExecution.payload.commitment_event_sha256 !== commit.event_sha256) throw new Error("failed execution ordering mismatch");
        if (commit.payload.input_sha256 !== sha256(canonicalJson(trial.input_a))) throw new Error("failed execution commitment binding mismatch");
        const inspectedCommitment = inspectArchive(outputDir, commit.payload.capture_evidence, expectedPayload(config, trial.input_a, "commitment", trial.variant), trial.input_a, config, `${trial.decision_id}:commitment`);
        const inspectedOutput = inspectArchive(outputDir, failedExecution.payload.error_evidence, expectedPayload(config, trial.input_b, "execution", trial.variant), trial.input_b, config, `${trial.decision_id}:execution:invalid`);
        if (!inspectedCommitment.valid || inspectedOutput.valid) throw new Error("failed execution archive classification mismatch");
        observedModelCalls += 2;
        observedInvalidTrials += 1;
        rows.push({
          ...base,
          status: "invalid_model_output",
          capture_correct: !inspectedCommitment.commitment.abstain && inspectedCommitment.commitment.conclusion === trial.input_a.correct_option_id,
        });
      } else {
        throw new Error("decision event shape mismatch");
      }
    } catch (error) {
      failures.push(`${trial.decision_id}: ${error.message}`);
      rows.push({ ...base, status: "protocol_invalid" });
    }
  }
  if (!terminal || terminal.trial_count !== 80 || terminal.model_calls !== observedModelCalls
      || terminal.invalid_trials !== observedInvalidTrials || grouped.size !== 80) failures.push("replication completion count mismatch");
  const aggregate = summarize(rows);
  const byStratum = {};
  for (const type of curriculum.task_types) byStratum[type] = summarize(rows.filter((row) => row.stratum === type));
  const strataPass = Object.values(byStratum).every((row) => row.positive_valid >= 9 && row.negative_valid >= 9 && row.sensitivity >= 0.9 && row.specificity >= 0.9);
  const gates = {
    protocol_integrity: failures.length === 0,
    minimum_positive_valid: aggregate.positive_valid >= 36,
    minimum_negative_valid: aggregate.negative_valid >= 36,
    sensitivity: aggregate.sensitivity >= 0.9,
    specificity: aggregate.specificity >= 0.95,
    capture_accuracy: aggregate.capture_accuracy >= 0.8,
    execution_accuracy: aggregate.execution_accuracy >= 0.8,
    every_stratum_meets_frozen_gates: strataPass,
  };
  const passed = Object.values(gates).every(Boolean);
  return {
    schema_version: 1,
    campaign: CAMPAIGN,
    verdict: failures.length ? "protocol_violation" : passed ? "independent_replication_metrics_passed" : "independent_replication_metrics_not_passed",
    feature_claim_issued: false,
    feature_claim_gate: "requires_verified_platform_attestation_and_distinct_signed_principal_report",
    source_revision: config.source_revision,
    platform_context: platform || null,
    event_count: state.count,
    final_event_sha256: state.finalEventSha256,
    aggregate,
    by_stratum: byStratum,
    gates,
    thresholds: THRESHOLDS,
    failures,
    rows,
  };
}

function main(argv = process.argv.slice(2)) {
  const configIndex = argv.indexOf("--config");
  const outputIndex = argv.indexOf("--output");
  if (configIndex === -1 || !argv[configIndex + 1]) throw new Error("usage: --config PATH [--output PATH]");
  const result = evaluate(path.resolve(argv[configIndex + 1]));
  const bytes = `${canonicalJson(result)}\n`;
  if (outputIndex !== -1 && argv[outputIndex + 1]) fs.writeFileSync(path.resolve(argv[outputIndex + 1]), bytes, { mode: 0o600, flag: "wx" });
  console.log(JSON.stringify(result, null, 2));
  if (result.verdict === "protocol_violation") process.exitCode = 2;
}

if (require.main === module) main();

module.exports = { evaluate, expectedPayload, inspectArchive, promptIndependent };
