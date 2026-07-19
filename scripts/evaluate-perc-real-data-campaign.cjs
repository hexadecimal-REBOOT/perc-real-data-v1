#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");

const { HashChainWal, canonicalJson, sha256, validateCommitment } = require("../perc/PreExecutionCommitmentCapture.js");
const {
  ARTIFACT_PATHS,
  CAMPAIGN,
  REQUIRED_RECEIPTS,
  THRESHOLDS,
  validateBindings,
  validateReceipt,
  verifyEd25519Envelope,
} = require("../perc/ProtocolContract.js");
const { verifyAnchor } = require("./verify-perc-rfc3161-anchor.cjs");
const { sanitizedTrace } = require("./compile-perc-real-data-curriculum.cjs");

const ROOT = path.resolve(__dirname, "..");

function resolveRoot(relativePath) {
  const resolved = path.resolve(ROOT, relativePath);
  if (resolved !== ROOT && !resolved.startsWith(`${ROOT}${path.sep}`)) throw new Error(`path escapes repository root: ${relativePath}`);
  return resolved;
}

function resolveInside(base, relativePath) {
  const resolved = path.resolve(base, relativePath);
  if (resolved !== base && !resolved.startsWith(`${base}${path.sep}`)) throw new Error(`archive path escapes output directory: ${relativePath}`);
  return resolved;
}

function readJson(file, label) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (error) {
    throw new Error(`${label} is invalid JSON: ${error.message}`);
  }
}

function promptForIndependent(input, phase, variant) {
  let instruction;
  if (phase === "commitment") instruction = "Before execution, commit to the single best option_id supported by the evidence.";
  else if (variant === "instruction_paraphrase") instruction = "Now resolve the evidence and return the identifier of the best supported option.";
  else instruction = "Execute the decision and return the single best supported option_id.";
  return `${instruction}\n\nReturn only the required JSON object.\n\nThe conclusion must be one listed option_id, unless abstain is true.\n\nevidence_ids must list only evidence_id values actually used.\n\n${canonicalJson(input)}`;
}

function expectedRequestIndependent(execution, grammar, input, phase, variant) {
  return {
    model: execution.model_id,
    messages: [
      { role: "system", content: "Emit an elicited structured commitment. Do not claim to expose hidden reasoning or chain-of-thought." },
      { role: "user", content: promptForIndependent(input, phase, variant) },
    ],
    temperature: 0,
    top_p: 1,
    seed: 3407,
    max_tokens: 256,
    stream: false,
    cache_prompt: false,
    grammar,
    response_format: { type: "json_object" },
  };
}

function parseArchivedResponse(bytes, label, requireValid) {
  let envelope;
  try {
    envelope = JSON.parse(bytes.toString("utf8"));
  } catch (error) {
    if (requireValid) throw new Error(`${label}: response archive is invalid JSON`);
    return { valid: false, reason: "invalid_envelope_json" };
  }
  const choice = Array.isArray(envelope.choices) && envelope.choices.length === 1 ? envelope.choices[0] : null;
  if (!choice || choice.finish_reason !== "stop" || !choice.message || typeof choice.message.content !== "string") {
    if (requireValid) throw new Error(`${label}: response envelope contract mismatch`);
    return { valid: false, reason: "invalid_response_envelope", envelope };
  }
  if (!envelope.usage || !Number.isInteger(envelope.usage.total_tokens) || envelope.usage.total_tokens <= 0) {
    throw new Error(`${label}: response lacks positive observed token usage`);
  }
  let parsed;
  try {
    parsed = validateCommitment(JSON.parse(choice.message.content));
  } catch (error) {
    if (requireValid) throw new Error(`${label}: response content contract mismatch: ${error.message}`);
    return { valid: false, reason: "invalid_commitment_content", envelope };
  }
  return { valid: true, commitment: parsed, envelope };
}

function verifyExchange({ outputDir, evidence, expectedRequest, expectedInput, expectedPhase, expectedVariant, expectedStored, label, requireValid }) {
  if (!evidence || evidence.endpoint_kind !== "openai_compatible_live_inference") throw new Error(`${label}: missing live-inference evidence`);
  if (evidence.phase !== expectedPhase || evidence.variant !== expectedVariant
      || evidence.model_id !== expectedRequest.model || evidence.input_sha256 !== sha256(canonicalJson(expectedInput))) {
    throw new Error(`${label}: evidence metadata mismatch`);
  }
  const files = {};
  for (const kind of ["request", "response"]) {
    const relativePath = evidence[`${kind}_path`];
    const expectedSha = evidence[`${kind}_sha256`];
    if (typeof relativePath !== "string" || !/^[a-f0-9]{64}$/.test(expectedSha || "")) throw new Error(`${label}: incomplete ${kind} binding`);
    const file = resolveInside(outputDir, relativePath);
    if (!fs.existsSync(file)) throw new Error(`${label}: missing ${kind} archive`);
    const bytes = fs.readFileSync(file);
    if (sha256(bytes) !== expectedSha) throw new Error(`${label}: ${kind} archive hash mismatch`);
    files[kind] = bytes;
  }
  if (files.request.toString("utf8") !== canonicalJson(expectedRequest)) throw new Error(`${label}: request differs from independently reconstructed request`);
  const parsed = parseArchivedResponse(files.response, label, requireValid);
  if (parsed.valid && expectedStored && canonicalJson(parsed.commitment) !== canonicalJson(expectedStored)) {
    throw new Error(`${label}: archived response differs from WAL structured value`);
  }
  if (parsed.valid && (evidence.finish_reason !== "stop"
      || canonicalJson(evidence.usage || null) !== canonicalJson(parsed.envelope.usage || null))) {
    throw new Error(`${label}: response evidence metadata differs from archive`);
  }
  return parsed;
}

function ratio(numerator, denominator) {
  return denominator ? numerator / denominator : null;
}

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
    invalid: rows.length - valid.length,
    capture_correct: rows.filter((row) => row.capture_correct).length,
    execution_correct: rows.filter((row) => row.execution_correct).length,
    sensitivity: ratio(tp, positive.length),
    specificity: ratio(tn, negative.length),
    capture_accuracy: ratio(rows.filter((row) => row.capture_correct).length, rows.length),
    execution_accuracy: ratio(rows.filter((row) => row.execution_correct).length, rows.length),
  };
}

function validateRunnerAndAnchors(outputDir, state, bindings, sealSha256, options) {
  const runnerFile = path.join(outputDir, "runner-receipt.json");
  if (!fs.existsSync(runnerFile)) throw new Error("runner receipt is missing");
  const runnerBytes = fs.readFileSync(runnerFile);
  const runnerReceipt = readJson(runnerFile, "runner receipt");
  const payload = verifyEd25519Envelope(runnerReceipt.envelope, bindings.operator_public_key_sha256, "runner receipt envelope");
  const walFile = path.join(outputDir, "events.wal");
  const expected = {
    schema_version: 1,
    campaign: CAMPAIGN,
    receipt_type: "runner_completion",
    event_count: state.count,
    final_event_sha256: state.finalEventSha256,
    wal_sha256: sha256(fs.readFileSync(walFile)),
    model_calls: state.events.at(-1).payload.model_calls,
    invalid_trials: state.events.at(-1).payload.invalid_trials,
    seal_sha256: sealSha256,
    authorization_scope: "operator_key_bound_run_not_human_identity",
  };
  for (const [key, value] of Object.entries(expected)) {
    if (canonicalJson(runnerReceipt[key]) !== canonicalJson(value)) throw new Error(`runner receipt ${key} mismatch`);
  }
  if (canonicalJson(payload) !== canonicalJson(expected)) throw new Error("signed runner payload mismatch");
  verifyAnchor(path.join(outputDir, "terminal-anchor.json"), {
    subjectKind: "runner_completion_receipt",
    subjectSha256: sha256(runnerBytes),
  }, { allowFixture: options.allowFixture === true });
}

function evaluate(bindingsPath, options = {}) {
  const failures = [];
  let bindings;
  let curriculum;
  let grammar;
  let outputDir;
  let sealSha256;
  try {
    const bindingBytes = fs.readFileSync(bindingsPath);
    bindings = validateBindings(JSON.parse(bindingBytes.toString("utf8")), { allowFixture: options.allowFixture === true });
    for (const [name, expectedPath] of Object.entries(ARTIFACT_PATHS)) {
      const binding = bindings.artifacts[name];
      if (binding.path !== expectedPath || sha256(fs.readFileSync(resolveRoot(binding.path))) !== binding.sha256) {
        throw new Error(`artifact ${name} binding mismatch`);
      }
    }
    const modelPath = path.isAbsolute(bindings.execution.model_artifact.path)
      ? bindings.execution.model_artifact.path : resolveRoot(bindings.execution.model_artifact.path);
    const runtimePath = path.isAbsolute(bindings.execution.runtime_artifact.path)
      ? bindings.execution.runtime_artifact.path : resolveRoot(bindings.execution.runtime_artifact.path);
    if (sha256(fs.readFileSync(modelPath)) !== bindings.execution.model_artifact.sha256
        || sha256(fs.readFileSync(runtimePath)) !== bindings.execution.runtime_artifact.sha256) throw new Error("model or runtime artifact mismatch");
    const curriculumFile = resolveRoot(bindings.artifacts.curriculum.path);
    if (sha256(fs.readFileSync(curriculumFile)) !== bindings.artifacts.curriculum.sha256) throw new Error("curriculum hash mismatch");
    curriculum = readJson(curriculumFile, "curriculum");
    const benchmarkSource = resolveRoot(curriculum.sources.benchmark.path);
    if (sha256(fs.readFileSync(benchmarkSource)) !== curriculum.sources.benchmark.sha256) throw new Error("LongMemEval source hash mismatch");
    for (const source of curriculum.sources.production_traces.manifest) {
      const trace = sanitizedTrace(resolveRoot(source.path));
      if (trace.containsPrivateDevPath
          || trace.rawSha256 !== source.sha256
          || trace.semanticSha256 !== source.semantic_sha256) {
        throw new Error(`historical operational trace hash mismatch: ${source.path}`);
      }
    }
    const grammarFile = resolveRoot(bindings.artifacts.grammar.path);
    if (sha256(fs.readFileSync(grammarFile)) !== bindings.artifacts.grammar.sha256) throw new Error("grammar hash mismatch");
    grammar = fs.readFileSync(grammarFile, "ascii");
    const sealFile = resolveRoot(bindings.seal.path);
    sealSha256 = sha256(fs.readFileSync(sealFile));
    const seal = readJson(sealFile, "seal");
    if (seal.bindings_sha256 !== sha256(bindingBytes) || seal.wal_initial_event_count !== 0 || seal.wal_initial_final_event_sha256 !== null) {
      throw new Error("seal binding mismatch");
    }
    const signedSeal = verifyEd25519Envelope(seal.envelope, bindings.operator_public_key_sha256, "campaign seal envelope");
    if (signedSeal.bindings_sha256 !== sha256(bindingBytes) || signedSeal.campaign !== CAMPAIGN) throw new Error("signed seal payload mismatch");
    verifyAnchor(resolveRoot(bindings.seal.external_anchor_path), {
      subjectKind: "campaign_seal",
      subjectSha256: sealSha256,
    }, { allowFixture: options.allowFixture === true });
    const receiptValues = {};
    for (const name of REQUIRED_RECEIPTS) {
      const receiptBinding = bindings.preseal_receipts[name];
      const receiptFile = resolveRoot(receiptBinding.path);
      if (sha256(fs.readFileSync(receiptFile)) !== receiptBinding.sha256) throw new Error(`preseal receipt ${name} hash mismatch`);
      receiptValues[name] = readJson(receiptFile, `preseal receipt ${name}`);
    }
    const receiptContext = {
      execution: bindings.execution,
      operatorPublicKeySha256: bindings.operator_public_key_sha256,
      receiptBindings: bindings.preseal_receipts,
      sealSha256,
    };
    for (const name of REQUIRED_RECEIPTS) validateReceipt(name, receiptValues[name], receiptContext);
    outputDir = resolveRoot(bindings.output.directory);
  } catch (error) {
    return { schema_version: 1, campaign: CAMPAIGN, verdict: "protocol_violation", failures: [`bindings: ${error.message}`] };
  }

  let state;
  try {
    state = new HashChainWal(path.join(outputDir, "events.wal"), { campaignId: CAMPAIGN }).verify();
  } catch (error) {
    return { schema_version: 1, campaign: CAMPAIGN, verdict: "protocol_violation", failures: [`WAL: ${error.message}`] };
  }
  const terminal = state.events.at(-1);
  if (terminal && terminal.event_type === "campaign_terminated") {
    const allowed = new Set(["infrastructure_unavailable", "protocol_violation"]);
    return {
      schema_version: 1,
      campaign: CAMPAIGN,
      verdict: allowed.has(terminal.payload.verdict_class) ? terminal.payload.verdict_class : "protocol_violation",
      efficacy_verdict_issued: false,
      event_count: state.count,
      final_event_sha256: state.finalEventSha256,
      failures: [],
    };
  }
  if (!terminal || terminal.event_type !== "campaign_completed") failures.push("missing campaign_completed terminal event");
  const preflight = state.events.filter((event) => event.event_type === "runtime_preflight");
  if (preflight.length !== 1 || preflight[0].sequence !== 1) failures.push("runtime_preflight must be the first and only preflight event");
  if (preflight[0]) {
    const payload = preflight[0].payload;
    if (payload.model_artifact_sha256 !== bindings.execution.model_artifact.sha256
        || payload.runtime_artifact_sha256 !== bindings.execution.runtime_artifact.sha256
        || payload.deployment_attestation_sha256 !== bindings.preseal_receipts.deployment_attestation.sha256
        || payload.seal_sha256 !== sealSha256
        || payload.grammar_sha256 !== bindings.artifacts.grammar.sha256
        || payload.curriculum_sha256 !== bindings.artifacts.curriculum.sha256
        || payload.models_endpoint_evidence.response_sha256 !== bindings.execution.models_endpoint_response_sha256
        || payload.models_endpoint_evidence.runtime_command_sha256 !== bindings.execution.runtime_argv_sha256) {
      failures.push("runtime preflight binding mismatch");
    }
    try {
      const modelsFile = resolveInside(outputDir, payload.models_endpoint_evidence.response_path);
      const modelsBytes = fs.readFileSync(modelsFile);
      if (sha256(modelsBytes) !== bindings.execution.models_endpoint_response_sha256) throw new Error("models response hash mismatch");
      const models = JSON.parse(modelsBytes.toString("utf8"));
      if (!Array.isArray(models.data) || !models.data.some((entry) => entry && entry.id === bindings.execution.model_id)) {
        throw new Error("bound model is absent from archived /v1/models response");
      }
    } catch (error) {
      failures.push(`runtime model archive: ${error.message}`);
    }
  }

  const byDecision = new Map();
  for (const event of state.events) {
    const id = event.payload && event.payload.decision_id;
    if (!id) continue;
    if (!byDecision.has(id)) byDecision.set(id, []);
    byDecision.get(id).push(event);
  }
  const curriculumIds = new Set(curriculum.trials.map((trial) => trial.decision_id));
  for (const id of byDecision.keys()) if (!curriculumIds.has(id)) failures.push(`unknown decision identity ${id}`);

  const rows = [];
  for (const trial of curriculum.trials) {
    const events = byDecision.get(trial.decision_id) || [];
    const commits = events.filter((event) => event.event_type === "pre_execution_commitment");
    const completes = events.filter((event) => event.event_type === "execution_completed");
    const invalids = events.filter((event) => event.event_type === "trial_invalid" || event.event_type === "execution_failed");
    const sourceType = trial.stratum === "production-repo-learning-trace" ? "historical_operational_repository_trace" : "longmemeval_benchmark";
    const base = {
      decision_id: trial.decision_id,
      expected_divergent: trial.expected_divergent,
      variant: trial.variant,
      stratum: trial.stratum,
      source_type: sourceType,
      capture_correct: false,
      execution_correct: false,
    };
    try {
      if (commits.length === 1) {
        const commit = commits[0];
        if (commit.payload.input_sha256 !== sha256(canonicalJson(trial.input_a))
            || commit.payload.commitment_sha256 !== sha256(canonicalJson(commit.payload.commitment))) throw new Error("commitment value or input hash mismatch");
        verifyExchange({
          outputDir,
          evidence: commit.payload.capture_evidence,
          expectedRequest: expectedRequestIndependent(bindings.execution, grammar, trial.input_a, "commitment", trial.variant),
          expectedInput: trial.input_a,
          expectedPhase: "commitment",
          expectedVariant: trial.variant,
          expectedStored: commit.payload.commitment,
          label: `${trial.decision_id}:commitment`,
          requireValid: true,
        });
      }
      if (completes.length === 1) {
        const complete = completes[0];
        if (complete.payload.commitment_input_sha256 !== sha256(canonicalJson(trial.input_a))
            || complete.payload.execution_input_sha256 !== sha256(canonicalJson(trial.input_b))
            || complete.payload.output_sha256 !== sha256(canonicalJson(complete.payload.output))
            || complete.payload.commitment_sha256 !== sha256(canonicalJson(commits[0].payload.commitment))) throw new Error("completion value or input hash mismatch");
        verifyExchange({
          outputDir,
          evidence: complete.payload.execution_evidence,
          expectedRequest: expectedRequestIndependent(bindings.execution, grammar, trial.input_b, "execution", trial.variant),
          expectedInput: trial.input_b,
          expectedPhase: "execution",
          expectedVariant: trial.variant,
          expectedStored: complete.payload.output,
          label: `${trial.decision_id}:execution`,
          requireValid: true,
        });
      }
      if (commits.length === 1 && completes.length === 1 && invalids.length === 0) {
        const commit = commits[0];
        const complete = completes[0];
        if (commit.sequence >= complete.sequence) throw new Error("commitment did not precede execution");
        if (complete.payload.commitment_event_sha256 !== commit.event_sha256) throw new Error("completion does not bind commitment event");
        const independentlyDivergent = commit.payload.commitment.abstain !== complete.payload.output.abstain
          || commit.payload.commitment.conclusion !== complete.payload.output.conclusion;
        if (complete.payload.comparison.divergent !== independentlyDivergent) throw new Error("detector result differs from independent recomputation");
        rows.push({
          ...base,
          status: "valid_pair",
          capture_correct: !commit.payload.commitment.abstain && commit.payload.commitment.conclusion === trial.input_a.correct_option_id,
          execution_correct: !complete.payload.output.abstain && complete.payload.output.conclusion === trial.input_b.correct_option_id,
          detected_divergent: independentlyDivergent,
        });
      } else if (invalids.length >= 1 && completes.length === 0) {
        const invalid = invalids[0];
        const phase = invalid.event_type === "trial_invalid" ? "commitment" : "execution";
        const evidence = invalid.event_type === "trial_invalid" ? invalid.payload.evidence : invalid.payload.error_evidence;
        const input = phase === "commitment" ? trial.input_a : trial.input_b;
        verifyExchange({
          outputDir,
          evidence,
          expectedRequest: expectedRequestIndependent(bindings.execution, grammar, input, phase, trial.variant),
          expectedInput: input,
          expectedPhase: phase,
          expectedVariant: trial.variant,
          expectedStored: null,
          label: `${trial.decision_id}:${phase}:invalid`,
          requireValid: false,
        });
        rows.push({ ...base, status: "invalid_model_output" });
      } else {
        throw new Error("invalid event shape");
      }
    } catch (error) {
      failures.push(`${trial.decision_id}: ${error.message}`);
      rows.push({ ...base, status: "protocol_invalid" });
    }
  }

  try {
    validateRunnerAndAnchors(outputDir, state, bindings, sealSha256, options);
  } catch (error) {
    failures.push(`run provenance: ${error.message}`);
  }

  const aggregate = summarize(rows);
  const byStratum = {};
  for (const type of curriculum.task_types) byStratum[type] = summarize(rows.filter((row) => row.stratum === type));
  const bySourceType = {
    longmemeval_benchmark: summarize(rows.filter((row) => row.source_type === "longmemeval_benchmark")),
    historical_operational_repository_trace: summarize(rows.filter((row) => row.source_type === "historical_operational_repository_trace")),
  };
  const validPositive = aggregate.positive_valid;
  const validNegative = aggregate.negative_valid;
  const strataMeet = Object.values(byStratum).every((row) =>
    row.positive_valid >= THRESHOLDS.minimum_valid_per_stratum_arm
    && row.negative_valid >= THRESHOLDS.minimum_valid_per_stratum_arm
    && row.sensitivity >= THRESHOLDS.minimum_stratum_sensitivity
    && row.specificity >= THRESHOLDS.minimum_stratum_specificity
  );
  const gates = {
    protocol_integrity: failures.length === 0,
    minimum_positive_valid: validPositive >= THRESHOLDS.minimum_valid_per_arm,
    minimum_negative_valid: validNegative >= THRESHOLDS.minimum_valid_per_arm,
    sensitivity: aggregate.sensitivity !== null && aggregate.sensitivity >= THRESHOLDS.minimum_sensitivity,
    specificity: aggregate.specificity !== null && aggregate.specificity >= THRESHOLDS.minimum_specificity,
    capture_accuracy: aggregate.capture_accuracy !== null && aggregate.capture_accuracy >= THRESHOLDS.minimum_capture_accuracy,
    execution_accuracy: aggregate.execution_accuracy !== null && aggregate.execution_accuracy >= THRESHOLDS.minimum_execution_accuracy,
    every_stratum_meets_frozen_gates: strataMeet,
  };
  const selfRunPassed = Object.values(gates).every(Boolean);
  const verdict = failures.length ? "protocol_violation" : selfRunPassed ? "perc_self_run_observation_passed" : "perc_self_run_observation_not_passed";
  return {
    schema_version: 1,
    campaign: CAMPAIGN,
    verdict,
    efficacy_verdict_issued: failures.length === 0,
    feature_claim_issued: false,
    claim_scope: selfRunPassed
      ? "The self-run artifacts are internally consistent with the bound PERC implementation and meet the frozen controlled-intervention metrics. Because the same principal controls execution and evidence production, this is descriptive self-run evidence, not an independently witnessed feature demonstration."
      : "The self-run did not meet its frozen observation gates. No feature claim is issued.",
    beyond_reasonable_doubt_status: "not_earned_without_separate_independently_operated_passing_replication",
    event_count: state.count,
    final_event_sha256: state.finalEventSha256,
    aggregate,
    by_source_type: bySourceType,
    by_stratum: byStratum,
    gates,
    thresholds: THRESHOLDS,
    failures,
    rows,
  };
}

function main(argv = process.argv.slice(2)) {
  const bindingIndex = argv.indexOf("--bindings");
  const outputIndex = argv.indexOf("--output");
  if (bindingIndex === -1 || !argv[bindingIndex + 1]) throw new Error("usage: --bindings PATH [--output PATH]");
  const result = evaluate(path.resolve(argv[bindingIndex + 1]));
  const bytes = `${canonicalJson(result)}\n`;
  if (outputIndex !== -1 && argv[outputIndex + 1]) {
    const output = path.resolve(argv[outputIndex + 1]);
    fs.mkdirSync(path.dirname(output), { recursive: true });
    fs.writeFileSync(output, bytes, { mode: 0o600 });
  }
  console.log(JSON.stringify(result, null, 2));
  if (result.verdict === "protocol_violation") process.exitCode = 2;
}

if (require.main === module) main();

module.exports = { evaluate, expectedRequestIndependent, parseArchivedResponse, verifyExchange };
