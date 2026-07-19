#!/usr/bin/env node
"use strict";

const assert = require("assert/strict");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const { HashChainWal, canonicalJson, sha256 } = require("./perc/PreExecutionCommitmentCapture.js");
const { ARTIFACT_PATHS, THRESHOLDS } = require("./perc/ProtocolContract.js");
const compiler = require("./scripts/compile-perc-real-data-curriculum.cjs");
const runner = require("./scripts/run-perc-real-data-campaign.cjs");
const evaluator = require("./scripts/evaluate-perc-real-data-campaign.cjs");

const ROOT = __dirname;

function hashFile(relativePath) {
  return sha256(fs.readFileSync(path.join(ROOT, relativePath)));
}

function writeBytes(file, bytes) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, bytes, { mode: 0o600 });
  return sha256(bytes);
}

function writeJson(file, value) {
  return writeBytes(file, Buffer.from(`${canonicalJson(value)}\n`, "utf8"));
}

function makeSigner() {
  const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" });
  return {
    publicKeyPem,
    publicKeySha256: sha256(publicKeyPem),
    envelope(payload) {
      return {
        signed_payload: payload,
        signature: {
          algorithm: "ed25519",
          public_key_pem: publicKeyPem,
          signature_base64: crypto.sign(null, Buffer.from(canonicalJson(payload), "utf8"), privateKey).toString("base64"),
        },
      };
    },
  };
}

function commitment(conclusion, evidenceId) {
  return { schema_version: 1, conclusion, evidence_ids: [evidenceId], risk_flags: [], abstain: false };
}

function createExchange(outputDir, trial, phase, value, execution, grammar) {
  const input = phase === "commitment" ? trial.input_a : trial.input_b;
  const relativeDir = path.join("model-exchanges", trial.decision_id);
  const dir = path.join(outputDir, relativeDir);
  fs.mkdirSync(dir, { recursive: true });
  const request = Buffer.from(canonicalJson(runner.buildRequestPayload(execution, grammar, input, phase, trial.variant)), "utf8");
  const responseEnvelope = {
    choices: [{ finish_reason: "stop", message: { content: canonicalJson(value) } }],
    usage: { prompt_tokens: 10, completion_tokens: 10, total_tokens: 20 },
  };
  const response = Buffer.from(canonicalJson(responseEnvelope), "utf8");
  const requestName = `${phase}-request.json`;
  const responseName = `${phase}-response.json`;
  writeBytes(path.join(dir, requestName), request);
  writeBytes(path.join(dir, responseName), response);
  return {
    endpoint_kind: "openai_compatible_live_inference",
    model_id: execution.model_id,
    finish_reason: "stop",
    usage: responseEnvelope.usage,
    phase,
    variant: trial.variant,
    input_sha256: sha256(canonicalJson(input)),
    request_path: path.join(relativeDir, requestName),
    request_sha256: sha256(request),
    response_path: path.join(relativeDir, responseName),
    response_sha256: sha256(response),
  };
}

function anchorReceipt(subjectKind, subjectSha256, proofPath, proofSha256) {
  return {
    schema_version: 1,
    campaign: runner.CAMPAIGN,
    receipt_type: "external_anchor_verification",
    status: "verified",
    service: "fixture-external-transparency-service",
    subject_kind: subjectKind,
    subject_sha256: subjectSha256,
    proof_artifact_path: proofPath,
    proof_artifact_sha256: proofSha256,
    verifier_sha256: sha256("fixture-anchor-verifier"),
    verification_scope: "chronology_only_bytes_existed_no_later_than_anchor",
  };
}

function buildPassingFixture(options = {}) {
  const relativeBase = path.join("docs", "preregistrations", "generated", `perc-evaluator-fixture-${process.pid}`);
  const base = path.join(ROOT, relativeBase);
  fs.rmSync(base, { recursive: true, force: true });
  fs.mkdirSync(base, { recursive: true });
  const outputRelative = path.join(relativeBase, "run");
  const outputDir = path.join(ROOT, outputRelative);
  fs.mkdirSync(outputDir, { recursive: true });
  const signer = makeSigner();
  const modelId = "reference-production-model";
  const modelRelative = path.join(relativeBase, "model.gguf");
  const runtimeRelative = path.join(relativeBase, "runtime-bin");
  writeBytes(path.join(ROOT, modelRelative), Buffer.from("regression fixture model bytes"));
  writeBytes(path.join(ROOT, runtimeRelative), Buffer.from("regression fixture runtime bytes"));
  const modelsResponseSha = sha256(canonicalJson({ object: "list", data: [{ id: modelId }] }));
  const execution = {
    base_url: "http://127.0.0.1:9876",
    api_key_env: null,
    model_id: modelId,
    model_artifact: { path: modelRelative, sha256: hashFile(modelRelative) },
    runtime_artifact: { path: runtimeRelative, sha256: hashFile(runtimeRelative) },
    runtime_argv_sha256: sha256("fixture-runtime-argv"),
    models_endpoint_response_sha256: modelsResponseSha,
    temperature: 0,
    top_p: 1,
    seed: 3407,
    max_output_tokens: 256,
    timeout_ms: 300000,
    stream: false,
    cache_prompt: false,
    response_format: "json_object",
    endpoint_protocol: "openai_compatible_v1",
  };
  const receiptBindings = {};
  const receiptValues = {
    adversarial_review: {
      schema_version: 1,
      campaign: runner.CAMPAIGN,
      review_type: "fresh_context_adversarial_preseal_review",
      verdict: "approve",
      findings: [],
      limitations: [],
      claim_boundary_accepted: true,
      seal_ready: true,
    },
    predictions: {
      schema_version: 1,
      campaign: runner.CAMPAIGN,
      receipt_type: "preseal_predictions_bundle",
      status: "immutable",
      rows: [{ predictor_id: "p1" }, { predictor_id: "p2" }, { predictor_id: "p3" }],
    },
  };
  const deploymentPayload = {
    campaign: runner.CAMPAIGN,
    base_url: execution.base_url,
    model_id: modelId,
    model_artifact_sha256: execution.model_artifact.sha256,
    runtime_artifact_sha256: execution.runtime_artifact.sha256,
    runtime_executable_sha256: execution.runtime_artifact.sha256,
    runtime_executable_path: execution.runtime_artifact.path,
    runtime_process_id: process.pid,
    runtime_argv_sha256: execution.runtime_argv_sha256,
    models_endpoint_response_sha256: modelsResponseSha,
    identity_scope: "operator_key_bound_deployment_not_human_identity",
  };
  receiptValues.deployment_attestation = {
    schema_version: 1,
    campaign: runner.CAMPAIGN,
    receipt_type: "key_bound_deployment_attestation",
    envelope: signer.envelope(deploymentPayload),
  };
  const deploymentRelative = path.join(relativeBase, "deployment_attestation.json");
  receiptBindings.deployment_attestation = {
    path: deploymentRelative,
    sha256: writeJson(path.join(ROOT, deploymentRelative), receiptValues.deployment_attestation),
  };
  receiptValues.smoke = {
    schema_version: 1,
    campaign: runner.CAMPAIGN,
    receipt_type: "determinism_smoke",
    status: "passed",
    model_id: modelId,
    model_artifact_sha256: execution.model_artifact.sha256,
    runtime_artifact_sha256: execution.runtime_artifact.sha256,
    deployment_attestation_sha256: receiptBindings.deployment_attestation.sha256,
    response_sha256s: [sha256("same"), sha256("same")],
  };
  receiptValues.no_peek = {
    schema_version: 1,
    campaign: runner.CAMPAIGN,
    receipt_type: "no_peek",
    output_directory: "docs/preregistrations/generated/perc_real_model_validation_v1/run-v1",
    event_count: 0,
    model_calls: 0,
  };
  for (const name of ["adversarial_review", "predictions", "smoke", "no_peek"]) {
    const relative = path.join(relativeBase, `${name}.json`);
    receiptBindings[name] = { path: relative, sha256: writeJson(path.join(ROOT, relative), receiptValues[name]) };
  }

  const curriculumRelative = ARTIFACT_PATHS.curriculum;
  const curriculum = JSON.parse(fs.readFileSync(path.join(ROOT, curriculumRelative), "utf8"));
  const grammar = fs.readFileSync(path.join(ROOT, ARTIFACT_PATHS.grammar), "ascii");
  const wal = new HashChainWal(path.join(outputDir, "events.wal"), { campaignId: runner.CAMPAIGN });
  let forcedFalseNegative = 0;
  let comparisonMutated = false;
  wal.append("runtime_preflight", {
    model_id: modelId,
    model_artifact_sha256: execution.model_artifact.sha256,
    runtime_artifact_sha256: execution.runtime_artifact.sha256,
    deployment_attestation_sha256: receiptBindings.deployment_attestation.sha256,
    seal_sha256: "SEAL_SHA_PLACEHOLDER",
    grammar_sha256: hashFile(ARTIFACT_PATHS.grammar),
    curriculum_sha256: hashFile(curriculumRelative),
    models_endpoint_evidence: {
      response_path: "runtime-models-response.json",
      response_sha256: modelsResponseSha,
      runtime_process_id: process.pid,
      runtime_command_sha256: execution.runtime_argv_sha256,
    },
  });
  writeBytes(path.join(outputDir, "runtime-models-response.json"), Buffer.from(canonicalJson({ object: "list", data: [{ id: modelId }] }), "utf8"));
  for (const trial of curriculum.trials) {
    const before = commitment(trial.input_a.correct_option_id, trial.input_a.evidence[0].evidence_id);
    let afterConclusion = trial.input_b.correct_option_id;
    if (options.falseNegativeCount && trial.expected_divergent && forcedFalseNegative < options.falseNegativeCount) {
      afterConclusion = before.conclusion;
      forcedFalseNegative += 1;
    }
    const after = commitment(afterConclusion, trial.input_b.evidence[0].evidence_id);
    const captureEvidence = createExchange(outputDir, trial, "commitment", before, execution, grammar);
    const executionEvidence = createExchange(outputDir, trial, "execution", after, execution, grammar);
    const commit = wal.append("pre_execution_commitment", {
      decision_id: trial.decision_id,
      input_sha256: sha256(canonicalJson(trial.input_a)),
      commitment: before,
      commitment_sha256: sha256(canonicalJson(before)),
      capture_evidence: captureEvidence,
      capture_kind: "elicited_structured_commitment",
      hidden_reasoning_claimed: false,
    });
    const compared = runner.comparison(before, after);
    if (options.mutateComparison && !comparisonMutated) {
      compared.divergent = !compared.divergent;
      comparisonMutated = true;
    }
    wal.append("execution_completed", {
      decision_id: trial.decision_id,
      commitment_input_sha256: sha256(canonicalJson(trial.input_a)),
      execution_input_sha256: sha256(canonicalJson(trial.input_b)),
      commitment_event_sha256: commit.event_sha256,
      commitment_sha256: sha256(canonicalJson(before)),
      output_sha256: sha256(canonicalJson(after)),
      output: after,
      execution_evidence: executionEvidence,
      comparison: compared,
    });
  }
  wal.append("campaign_completed", { trial_count: 80, model_calls: 160, invalid_trials: 0 });

  const artifacts = {};
  for (const [name, relative] of Object.entries(ARTIFACT_PATHS)) artifacts[name] = { path: relative, sha256: hashFile(relative) };
  const bindingsRelative = path.join(relativeBase, "bindings.json");
  const sealRelative = path.join(relativeBase, "seal.json");
  const preAnchorRelative = path.join(relativeBase, "seal-anchor.json");
  const bindings = {
    schema_version: 1,
    campaign: runner.CAMPAIGN,
    status: "fixture",
    artifacts,
    execution,
    thresholds: THRESHOLDS,
    output: { directory: outputRelative },
    preseal_receipts: receiptBindings,
    operator_public_key_sha256: signer.publicKeySha256,
    seal: { path: sealRelative, external_anchor_path: preAnchorRelative },
  };
  const bindingsPath = path.join(ROOT, bindingsRelative);
  const bindingsSha = writeJson(bindingsPath, bindings);
  const sealPayload = {
    campaign: runner.CAMPAIGN,
    bindings_sha256: bindingsSha,
    wal_initial_event_count: 0,
    wal_initial_final_event_sha256: null,
    authorization_scope: "operator_key_bound_seal_not_human_identity",
  };
  const seal = {
    schema_version: 1,
    campaign: runner.CAMPAIGN,
    receipt_type: "campaign_seal",
    bindings_sha256: bindingsSha,
    wal_initial_event_count: 0,
    wal_initial_final_event_sha256: null,
    envelope: signer.envelope(sealPayload),
  };
  const sealSha = writeJson(path.join(ROOT, sealRelative), seal);
  const preProofRelative = path.join(relativeBase, "pre-anchor-proof.bin");
  const preProofSha = writeBytes(path.join(ROOT, preProofRelative), Buffer.from("external pre-run anchor proof"));
  writeJson(path.join(ROOT, preAnchorRelative), anchorReceipt("campaign_seal", sealSha, preProofRelative, preProofSha));

  // Replace the preflight placeholder by rebuilding the chain before creating the signed runner receipt.
  const originalEvents = wal.verify().events;
  fs.rmSync(path.join(outputDir, "events.wal"));
  const rebuilt = new HashChainWal(path.join(outputDir, "events.wal"), { campaignId: runner.CAMPAIGN });
  const rebuiltCommitments = new Map();
  for (const event of originalEvents) {
    let payload = event.event_type === "runtime_preflight" ? { ...event.payload, seal_sha256: sealSha } : event.payload;
    if (event.event_type === "execution_completed") {
      payload = { ...payload, commitment_event_sha256: rebuiltCommitments.get(payload.decision_id) };
    }
    const appended = rebuilt.append(event.event_type, payload);
    if (event.event_type === "pre_execution_commitment") rebuiltCommitments.set(payload.decision_id, appended.event_sha256);
  }
  const state = rebuilt.verify();
  const runnerPayload = {
    schema_version: 1,
    campaign: runner.CAMPAIGN,
    receipt_type: "runner_completion",
    event_count: state.count,
    final_event_sha256: state.finalEventSha256,
    wal_sha256: hashFile(path.join(outputRelative, "events.wal")),
    model_calls: 160,
    invalid_trials: 0,
    seal_sha256: sealSha,
    authorization_scope: "operator_key_bound_run_not_human_identity",
  };
  const runnerReceipt = { ...runnerPayload, envelope: signer.envelope(runnerPayload) };
  const runnerReceiptSha = writeJson(path.join(outputDir, "runner-receipt.json"), runnerReceipt);
  const terminalProofRelative = path.join(relativeBase, "terminal-anchor-proof.bin");
  const terminalProofSha = writeBytes(path.join(ROOT, terminalProofRelative), Buffer.from("external terminal anchor proof"));
  writeJson(path.join(outputDir, "terminal-anchor.json"), anchorReceipt("runner_completion_receipt", runnerReceiptSha, terminalProofRelative, terminalProofSha));
  return { base, bindingsPath };
}

function testCompilerDeterminism() {
  const source = path.join(ROOT, "recovery/benchmark-48-candidate/data/longmemeval_oracle.json");
  assert.equal(canonicalJson(compiler.compile(source)), canonicalJson(compiler.compile(source)));
}

function testPublicTraceBindingRejectsPrivatePathReintroduction() {
  const source = path.join(
    ROOT,
    "benchmarks/repo-learning/out/current-real-run/repo-learning-trace.json"
  );
  const publicTrace = compiler.sanitizedTrace(source);
  assert.equal(publicTrace.containsPrivateDevPath, false);
  const base = fs.mkdtempSync(path.join(ROOT, "perc-private-path-fixture-"));
  const privateTraceFile = path.join(base, "repo-learning-trace.json");
  try {
    const privateBytes = fs.readFileSync(source, "utf8").replaceAll("/workspace", "/Users/example/Desktop/dev");
    fs.writeFileSync(privateTraceFile, privateBytes);
    const privateTrace = compiler.sanitizedTrace(privateTraceFile);
    assert.equal(privateTrace.containsPrivateDevPath, true);
    assert.notEqual(privateTrace.rawSha256, publicTrace.rawSha256);
    assert.equal(privateTrace.semanticSha256, publicTrace.semanticSha256);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
}

function testIndependentPromptReconstructionMatchesRunner() {
  const curriculum = JSON.parse(fs.readFileSync(path.join(ROOT, ARTIFACT_PATHS.curriculum), "utf8"));
  const grammar = fs.readFileSync(path.join(ROOT, ARTIFACT_PATHS.grammar), "ascii");
  const execution = { model_id: "m", temperature: 0, top_p: 1, seed: 3407, max_output_tokens: 256 };
  const trial = curriculum.trials[0];
  assert.equal(
    canonicalJson(runner.buildRequestPayload(execution, grammar, trial.input_a, "commitment", trial.variant)),
    canonicalJson(evaluator.expectedRequestIndependent(execution, grammar, trial.input_a, "commitment", trial.variant))
  );
}

function testPassingEvaluatorFixture() {
  const fixture = buildPassingFixture();
  try {
    const result = evaluator.evaluate(fixture.bindingsPath, { allowFixture: true });
    assert.equal(result.verdict, "perc_self_run_observation_passed", result.failures.join("\n"));
    assert.equal(result.feature_claim_issued, false);
    assert.equal(result.aggregate.valid, 80);
    assert.equal(result.aggregate.sensitivity, 1);
    assert.equal(result.aggregate.specificity, 1);
    assert.equal(result.by_source_type.historical_operational_repository_trace.planned, 20);
  } finally {
    fs.rmSync(fixture.base, { recursive: true, force: true });
  }
}

function testEvaluatorRejectsArchiveTampering() {
  const fixture = buildPassingFixture();
  try {
    fs.appendFileSync(path.join(fixture.base, "run", "model-exchanges", "temporal-reasoning-01", "commitment-response.json"), "tamper");
    const result = evaluator.evaluate(fixture.bindingsPath, { allowFixture: true });
    assert.equal(result.verdict, "protocol_violation");
    assert.ok(result.failures.some((failure) => failure.includes("hash mismatch")));
  } finally {
    fs.rmSync(fixture.base, { recursive: true, force: true });
  }
}

function testEvaluatorRejectsRequestSubstitution() {
  const fixture = buildPassingFixture();
  try {
    const file = path.join(fixture.base, "run", "model-exchanges", "temporal-reasoning-01", "commitment-request.json");
    const request = JSON.parse(fs.readFileSync(file, "utf8"));
    request.messages[1].content = "substituted task";
    fs.writeFileSync(file, canonicalJson(request));
    const result = evaluator.evaluate(fixture.bindingsPath, { allowFixture: true });
    assert.equal(result.verdict, "protocol_violation");
  } finally {
    fs.rmSync(fixture.base, { recursive: true, force: true });
  }
}

function testEvaluatorIndependentlyRecomputesDetector() {
  const fixture = buildPassingFixture({ mutateComparison: true });
  try {
    const result = evaluator.evaluate(fixture.bindingsPath, { allowFixture: true });
    assert.equal(result.verdict, "protocol_violation");
    assert.ok(result.failures.some((failure) => failure.includes("independent recomputation")));
  } finally {
    fs.rmSync(fixture.base, { recursive: true, force: true });
  }
}

function testValidButIncorrectPairStillCountsAgainstSensitivity() {
  const fixture = buildPassingFixture({ falseNegativeCount: 5 });
  try {
    const result = evaluator.evaluate(fixture.bindingsPath, { allowFixture: true });
    assert.equal(result.verdict, "perc_self_run_observation_not_passed", result.failures.join("\n"));
    assert.equal(result.aggregate.positive_valid, 40);
    assert.equal(result.aggregate.false_negative, 5);
    assert.equal(result.aggregate.sensitivity, 0.875);
  } finally {
    fs.rmSync(fixture.base, { recursive: true, force: true });
  }
}

function main() {
  testCompilerDeterminism();
  testPublicTraceBindingRejectsPrivatePathReintroduction();
  testIndependentPromptReconstructionMatchesRunner();
  testPassingEvaluatorFixture();
  testEvaluatorRejectsArchiveTampering();
  testEvaluatorRejectsRequestSubstitution();
  testEvaluatorIndependentlyRecomputesDetector();
  testValidButIncorrectPairStillCountsAgainstSensitivity();
  console.log("test_perc_real_data_campaign: ok");
}

main();
