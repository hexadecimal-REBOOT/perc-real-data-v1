"use strict";

const assert = require("assert/strict");
const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");

const { HashChainWal, PreExecutionCommitmentCapture, canonicalJson, sha256 } = require("./perc/PreExecutionCommitmentCapture.js");
const { bindConfig } = require("./scripts/bind-perc-provider-replication.cjs");
const providerRunner = require("./scripts/run-perc-provider-replication.cjs");
const providerEvaluator = require("./scripts/evaluate-perc-provider-replication.cjs");
const { createReport, INDEPENDENCE_DECLARATION } = require("./scripts/create-perc-independent-report.cjs");
const { createManifest } = require("./scripts/create-perc-evidence-manifest.cjs");
const { verifyPackage, verifySignedReport } = require("./scripts/verify-perc-independent-report.cjs");

const ROOT = __dirname;

function temporaryDirectory() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "perc-provider-test-"));
}

function testProviderBinderPinsRevisionAndCurriculum() {
  const base = temporaryDirectory();
  try {
    const output = path.join(base, "provider-config.json");
    bindConfig({
      templateFile: path.join(ROOT, "docs/reproduction/perc-real-data-v1/provider-config.template.json"),
      outputFile: output,
      revision: "a".repeat(40),
    });
    const config = JSON.parse(fs.readFileSync(output, "utf8"));
    assert.equal(config.status, "sealed_public_replication");
    assert.equal(config.source_revision, "a".repeat(40));
    assert.match(config.curriculum_sha256, /^[a-f0-9]{64}$/);
    assert.equal(config.original_principal_github_owner, "hexadecimal-REBOOT");
    assert.throws(() => bindConfig({
      templateFile: path.join(ROOT, "docs/reproduction/perc-real-data-v1/provider-config.template.json"),
      outputFile: output,
      revision: "a".repeat(40),
    }), /already exists/);
  } finally {
    fs.rmSync(base, { recursive: true, force: true });
  }
}

function testProviderRequestIsIndependentlyReconstructed() {
  const config = {
    requested_model: "deepseek-v4-pro",
  };
  const input = { question: "q", options: [{ option_id: "a", value: "A" }], evidence: [{ evidence_id: "e", content: "A" }] };
  for (const [phase, variant] of [["commitment", "context_swap"], ["execution", "instruction_paraphrase"]]) {
    assert.equal(
      canonicalJson(providerRunner.payload(config, input, phase, variant)),
      canonicalJson(providerEvaluator.expectedPayload(config, input, phase, variant))
    );
  }
}

function testProviderRunnerRejectsNonGitHubExecution() {
  const original = {
    GITHUB_ACTIONS: process.env.GITHUB_ACTIONS,
    GITHUB_REPOSITORY: process.env.GITHUB_REPOSITORY,
    GITHUB_RUN_ID: process.env.GITHUB_RUN_ID,
    GITHUB_SHA: process.env.GITHUB_SHA,
    RUNNER_ENVIRONMENT: process.env.RUNNER_ENVIRONMENT,
    ImageOS: process.env.ImageOS,
    ImageVersion: process.env.ImageVersion,
  };
  try {
    for (const key of Object.keys(original)) delete process.env[key];
    assert.throws(() => providerRunner.platformContext({ source_revision: "a".repeat(40), requested_model: "deepseek-v4-pro" }), /GitHub-hosted/);
    Object.assign(process.env, {
      GITHUB_ACTIONS: "true",
      GITHUB_REPOSITORY: "independent-lab/mumpixDB",
      GITHUB_RUN_ID: "123",
      GITHUB_SHA: "a".repeat(40),
      RUNNER_ENVIRONMENT: "github-hosted",
      ImageOS: "ubuntu24",
      ImageVersion: "fixture",
    });
    assert.equal(providerRunner.platformContext({ source_revision: "a".repeat(40), requested_model: "deepseek-v4-pro" }).github_run_id, "123");
  } finally {
    for (const [key, value] of Object.entries(original)) {
      if (value === undefined) delete process.env[key];
      else process.env[key] = value;
    }
  }
}

function testProviderRejectsSemanticAndAmbiguousCommitments() {
  const config = { requested_model: "deepseek-v4-pro", response_model_id: "deepseek-v4-pro" };
  const input = { options: [{ option_id: "allowed" }], evidence: [{ evidence_id: "e1" }] };
  const envelope = (content) => Buffer.from(canonicalJson({
    model: "deepseek-v4-pro",
    choices: [{ finish_reason: "stop", message: { content } }],
    usage: { total_tokens: 2 },
  }));
  const semantic = canonicalJson({ schema_version: 1, conclusion: "invented", evidence_ids: ["invented-evidence"], risk_flags: [], abstain: false });
  assert.throws(() => providerRunner.parseResponse(envelope(semantic), config, {}, input), /invalid: output_contract/);
  const duplicate = '{"abstain":false,"conclusion":"allowed","conclusion":"allowed","evidence_ids":["e1"],"risk_flags":[],"schema_version":1}';
  assert.throws(() => providerRunner.parseResponse(envelope(duplicate), config, {}, input), /invalid: output_contract/);
  const substituted = JSON.parse(envelope(semantic));
  substituted.model = "deepseek-v4-lite";
  assert.throws(() => providerRunner.parseResponse(Buffer.from(canonicalJson(substituted)), config, {}, input), /model identity mismatch/);
}

function reportFixture(owner) {
  const base = temporaryDirectory();
  const configFile = path.join(base, "config.json");
  const evaluationFile = path.join(base, "evaluation.json");
  const evidenceFile = path.join(base, "evidence.tar.gz");
  const outputFile = path.join(base, "report.json");
  fs.writeFileSync(configFile, JSON.stringify({
    campaign: "perc_real_model_validation_v1_independent_replication",
    status: "sealed_public_replication",
    source_revision: "b".repeat(40),
    original_principal_github_owner: "hexadecimal-REBOOT",
  }));
  fs.writeFileSync(evaluationFile, `${canonicalJson({ campaign: "perc_real_model_validation_v1_independent_replication", verdict: "independent_replication_metrics_passed" })}\n`);
  fs.writeFileSync(evidenceFile, "evidence");
  const { privateKey } = crypto.generateKeyPairSync("ed25519");
  const privateKeyBase64 = Buffer.from(privateKey.export({ type: "pkcs8", format: "pem" }), "utf8").toString("base64");
  const report = createReport({
    configFile,
    evaluationFile,
    evidenceManifestFile: evidenceFile,
    outputFile,
    repository: `${owner}/mumpixDB`,
    runId: "12345",
    privateKeyBase64,
  });
  return { base, report };
}

function testSignedIndependentReport() {
  const fixture = reportFixture("independent-lab");
  try {
    const payload = verifySignedReport(fixture.report);
    assert.equal(payload.report_class, "independent_platform_attested");
    assert.equal(payload.independence_declaration, INDEPENDENCE_DECLARATION);
    const tampered = structuredClone(fixture.report);
    tampered.signed_payload.metrics_passed = false;
    assert.throws(() => verifySignedReport(tampered), /signature verification failed/);
  } finally {
    fs.rmSync(fixture.base, { recursive: true, force: true });
  }
}

function testSameOwnerCannotSelfClassifyAsIndependent() {
  const fixture = reportFixture("hexadecimal-REBOOT");
  try {
    const payload = verifySignedReport(fixture.report);
    assert.equal(payload.report_class, "platform_attested_self_run");
    assert.equal(payload.distinct_from_original_principal, false);
    assert.equal(payload.independence_declaration, null);
  } finally {
    fs.rmSync(fixture.base, { recursive: true, force: true });
  }
}

function testWorkflowCarriesPlatformAndReportGates() {
  const workflow = fs.readFileSync(path.join(ROOT, ".github/workflows/perc-independent-replication.yml"), "utf8");
  for (const required of [
    "runs-on: ubuntu-24.04",
    "DEEPSEEK_API_KEY",
    "PERC_REPORT_SIGNING_KEY_PEM_B64",
    "create-perc-independent-report.cjs",
    "actions/attest-build-provenance@e8998f949152b193b063cb0ec769d69d929409be",
    "evidence-manifest.json",
    "independent-report.json",
  ]) assert.ok(workflow.includes(required), `workflow lacks ${required}`);
}

function writeProviderExchange(root, outputDir, config, trial, input, phase, commitment) {
  const directory = path.join(outputDir, "model-exchanges", trial.decision_id);
  fs.mkdirSync(directory, { recursive: true });
  const request = Buffer.from(canonicalJson(providerRunner.payload(config, input, phase, trial.variant)), "utf8");
  const response = Buffer.from(canonicalJson({
    model: "deepseek-v4-pro",
    choices: [{ finish_reason: "stop", message: { content: canonicalJson(commitment) } }],
    usage: { prompt_tokens: 10, completion_tokens: 10, total_tokens: 20 },
  }), "utf8");
  const requestFile = path.join(directory, `${phase}-request.json`);
  const responseFile = path.join(directory, `${phase}-response.json`);
  fs.writeFileSync(requestFile, request);
  fs.writeFileSync(responseFile, response);
  return {
    endpoint_kind: "deepseek_https_provider",
    request_path: path.relative(outputDir, requestFile),
    request_sha256: sha256(request),
    response_path: path.relative(outputDir, responseFile),
    response_sha256: sha256(response),
    requested_model: config.requested_model,
    response_model: "deepseek-v4-pro",
    finish_reason: "stop",
    usage: { prompt_tokens: 10, completion_tokens: 10, total_tokens: 20 },
    phase,
    variant: trial.variant,
    input_sha256: sha256(canonicalJson(input)),
  };
}

async function providerEvaluationFixture(options = {}) {
  const root = temporaryDirectory();
  const curriculumRelative = "docs/preregistrations/generated/perc_real_model_validation_v1/curriculum.json";
  const outputRelative = "docs/reproduction/perc-real-data-v1/output";
  const curriculumFile = path.join(root, curriculumRelative);
  const outputDir = path.join(root, outputRelative);
  fs.mkdirSync(path.dirname(curriculumFile), { recursive: true });
  fs.mkdirSync(outputDir, { recursive: true });
  const curriculumBytes = fs.readFileSync(path.join(ROOT, curriculumRelative));
  fs.writeFileSync(curriculumFile, curriculumBytes);
  const config = {
    schema_version: 1,
    campaign: "perc_real_model_validation_v1_independent_replication",
    status: "sealed_public_replication",
    original_principal_github_owner: "hexadecimal-REBOOT",
    api_base: "https://api.deepseek.com",
    api_key_env: "DEEPSEEK_API_KEY",
    requested_model: "deepseek-v4-pro",
    response_model_id: "deepseek-v4-pro",
    temperature: 0,
    top_p: 1,
    max_output_tokens: 256,
    timeout_ms: 300000,
    curriculum_path: curriculumRelative,
    curriculum_sha256: sha256(curriculumBytes),
    source_revision: "c".repeat(40),
    output_directory: outputRelative,
  };
  const configFile = path.join(root, "docs/reproduction/perc-real-data-v1/provider-config.json");
  fs.writeFileSync(configFile, `${canonicalJson(config)}\n`);
  const curriculum = JSON.parse(curriculumBytes);
  const wal = new HashChainWal(path.join(outputDir, "events.wal"), { campaignId: config.campaign });
  wal.append("platform_context", {
    github_actions: "true",
    github_repository: "independent-lab/mumpixDB",
    github_run_id: "12345",
    github_sha: config.source_revision,
    runner_environment: "github-hosted",
    runner_image_os: "ubuntu24",
    runner_image_version: "fixture",
    source_revision: config.source_revision,
    provider_host: "api.deepseek.com",
    requested_model: config.requested_model,
  });
  let modelCalls = 0;
  let invalidTrials = 0;
  for (const [index, trial] of curriculum.trials.entries()) {
    const makeCommitment = (input) => ({
      schema_version: 1,
      conclusion: input.correct_option_id,
      evidence_ids: [input.evidence[0].evidence_id],
      risk_flags: [],
      abstain: false,
    });
    const before = makeCommitment(trial.input_a);
    const after = makeCommitment(trial.input_b);
    if (index < (options.invalidCommitmentCount || 0)) {
      const evidence = writeProviderExchange(root, outputDir, config, trial, trial.input_a, "commitment", { schema_version: 1, conclusion: trial.input_a.correct_option_id });
      wal.append("decision_invalid", {
        decision_id: trial.decision_id,
        phase: "commitment",
        input_sha256: sha256(canonicalJson(trial.input_a)),
        invalid_reason_code: "output_contract",
        model_evidence: evidence,
      });
      modelCalls += 1;
      invalidTrials += 1;
      continue;
    }
    const capture = new PreExecutionCommitmentCapture({
      wal,
      captureCommitment: async () => ({
        commitment: before,
        evidence: writeProviderExchange(root, outputDir, config, trial, trial.input_a, "commitment", before),
      }),
      compare: async (left, right) => ({
        divergent: left.abstain !== right.abstain || left.conclusion !== right.conclusion,
        conclusion_changed: left.conclusion !== right.conclusion,
        abstention_changed: left.abstain !== right.abstain,
      }),
    });
    await capture.execute({
      decisionId: trial.decision_id,
      input: trial.input_a,
      action: async () => ({
        input: trial.input_b,
        output: after,
        evidence: writeProviderExchange(root, outputDir, config, trial, trial.input_b, "execution", after),
      }),
    });
    modelCalls += 2;
  }
  wal.append("replication_completed", { trial_count: 80, model_calls: modelCalls, invalid_trials: invalidTrials });
  return { root, configFile, wal };
}

async function testInvalidModelActionIsDataNotProtocolFailure() {
  const fixture = await providerEvaluationFixture({ invalidCommitmentCount: 1 });
  try {
    const result = providerEvaluator.evaluate(fixture.configFile, { root: fixture.root });
    assert.notEqual(result.verdict, "protocol_violation", result.failures.join("\n"));
    assert.equal(result.event_count, 161);
    assert.equal(result.rows.filter((row) => row.status === "invalid_model_output").length, 1);
    assert.equal(result.aggregate.valid, 79);
  } finally {
    fs.rmSync(fixture.root, { recursive: true, force: true });
  }
}

async function testProviderEvaluatorFullLifecycle() {
  const fixture = await providerEvaluationFixture();
  try {
    const result = providerEvaluator.evaluate(fixture.configFile, { root: fixture.root });
    assert.equal(result.verdict, "independent_replication_metrics_passed", result.failures.join("\n"));
    assert.equal(result.event_count, 162);
    assert.equal(result.platform_context.github_repository, "independent-lab/mumpixDB");
    fixture.wal.append("unexpected_extra_event", { reason: "must fail exact lifecycle" });
    const tampered = providerEvaluator.evaluate(fixture.configFile, { root: fixture.root });
    assert.equal(tampered.verdict, "protocol_violation");
    assert.ok(tampered.failures.includes("replication lifecycle mismatch"));
  } finally {
    fs.rmSync(fixture.root, { recursive: true, force: true });
  }
}

async function testFinalVerifierReplaysEvidenceBeforeClaim() {
  const fixture = await providerEvaluationFixture();
  const oldPath = process.env.PATH;
  try {
    const evaluation = providerEvaluator.evaluate(fixture.configFile, { root: fixture.root });
    const evaluationFile = path.join(fixture.root, "docs/reproduction/perc-real-data-v1/output/evaluation.json");
    fs.writeFileSync(evaluationFile, `${canonicalJson(evaluation)}\n`);
    const manifestFile = path.join(fixture.root, "evidence-manifest.json");
    createManifest({ root: fixture.root, outputFile: manifestFile });
    const { privateKey } = crypto.generateKeyPairSync("ed25519");
    const reportFile = path.join(fixture.root, "independent-report.json");
    createReport({
      configFile: fixture.configFile,
      evaluationFile,
      evidenceManifestFile: manifestFile,
      outputFile: reportFile,
      repository: "independent-lab/mumpixDB",
      runId: "12345",
      privateKeyBase64: Buffer.from(privateKey.export({ type: "pkcs8", format: "pem" }), "utf8").toString("base64"),
    });
    const bin = path.join(fixture.root, "bin");
    fs.mkdirSync(bin);
    fs.writeFileSync(path.join(bin, "gh"), "#!/bin/sh\nprintf '[{\"attestation\":{},\"verificationResult\":{\"statement\":{}}}]'\n", { mode: 0o755 });
    const ghExecutable = path.join(bin, "gh");
    process.env.PATH = `${bin}:${oldPath}`;
    const bundleA = path.join(fixture.root, "evidence.jsonl");
    const bundleB = path.join(fixture.root, "report.jsonl");
    fs.writeFileSync(bundleA, "fixture");
    fs.writeFileSync(bundleB, "fixture");
    const policyFile = path.join(fixture.root, "verification-policy.json");
    const policy = {
      schema_version: 1,
      campaign: "perc_real_model_validation_v1_independent_replication",
      status: "sealed_public_verification_policy",
      reviewed_source_revision: "c".repeat(40),
      curriculum_sha256: "226ab99a7fff379ddc7a9f4d6ffb89f23a736629408d63ea2d5a926a51ee4c3b",
      original_principal_github_owner: "hexadecimal-REBOOT",
      workflow_path: ".github/workflows/perc-independent-replication.yml",
      gh_attestation_verifier: { version: "fixture", executable_sha256: sha256(fs.readFileSync(ghExecutable)) },
      external_anchor: { receipt_path: path.join(fixture.root, "policy-anchor.json") },
    };
    fs.writeFileSync(policyFile, `${canonicalJson(policy)}\n`);
    const proof = path.join(fixture.root, "policy-proof.bin");
    fs.writeFileSync(proof, "fixture anchor proof");
    fs.writeFileSync(path.join(fixture.root, "policy-anchor.json"), `${canonicalJson({ schema_version: 1, campaign: "perc_real_model_validation_v1", status: "verified", service: "fixture-external-transparency-service", subject_kind: "provider_verification_policy", subject_sha256: sha256(fs.readFileSync(policyFile)), proof_artifact_path: proof, proof_artifact_sha256: sha256(fs.readFileSync(proof)) })}\n`);
    const result = verifyPackage({ evidenceDirectory: fixture.root, manifestFile, reportFile, manifestBundle: bundleA, reportBundle: bundleB, policyFile, ghExecutable, allowFixture: true });
    assert.equal(result.verdict, "perc_replication_dossier_mechanical_checks_passed");
    assert.equal(result.feature_claim_issued, false);
    fs.appendFileSync(reportFile, "tamper");
    assert.throws(() => verifyPackage({ evidenceDirectory: fixture.root, manifestFile, reportFile, manifestBundle: bundleA, reportBundle: bundleB, policyFile, ghExecutable, allowFixture: true }));
  } finally {
    process.env.PATH = oldPath;
    fs.rmSync(fixture.root, { recursive: true, force: true });
  }
}

async function main() {
  testProviderBinderPinsRevisionAndCurriculum();
  testProviderRequestIsIndependentlyReconstructed();
  testProviderRunnerRejectsNonGitHubExecution();
  testProviderRejectsSemanticAndAmbiguousCommitments();
  testSignedIndependentReport();
  testSameOwnerCannotSelfClassifyAsIndependent();
  testWorkflowCarriesPlatformAndReportGates();
  await testProviderEvaluatorFullLifecycle();
  await testInvalidModelActionIsDataNotProtocolFailure();
  await testFinalVerifierReplaysEvidenceBeforeClaim();
  console.log("test_perc_provider_replication: ok");
}

main().catch((error) => { console.error(error); process.exit(1); });
