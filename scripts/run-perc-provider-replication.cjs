#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");

const {
  HashChainWal,
  PreExecutionCommitmentCapture,
  canonicalJson,
  sha256,
  validateCommitment,
} = require("../perc/PreExecutionCommitmentCapture.js");

const ROOT = path.resolve(__dirname, "..");
const CAMPAIGN = "perc_real_model_validation_v1_independent_replication";

class InvalidModelActionError extends Error {
  constructor(reasonCode, evidence) {
    super(`provider model action is invalid: ${reasonCode}`);
    this.name = "InvalidModelActionError";
    this.reasonCode = reasonCode;
    this.evidence = evidence;
  }
}

function resolveRoot(relative) {
  const file = path.resolve(ROOT, relative);
  if (file !== ROOT && !file.startsWith(`${ROOT}${path.sep}`)) throw new Error(`path escapes repository root: ${relative}`);
  return file;
}

function loadConfig(file) {
  const value = JSON.parse(fs.readFileSync(file, "utf8"));
  if (value.schema_version !== 1 || value.campaign !== CAMPAIGN || value.status !== "sealed_public_replication") throw new Error("provider config is not sealed");
  if (value.api_base !== "https://api.deepseek.com" || value.api_key_env !== "DEEPSEEK_API_KEY") throw new Error("provider endpoint contract mismatch");
  if (value.original_principal_github_owner !== "hexadecimal-REBOOT") throw new Error("original principal binding mismatch");
  if (value.temperature !== 0 || value.top_p !== 1 || value.max_output_tokens !== 256 || value.timeout_ms !== 300000) throw new Error("sampler contract mismatch");
  if (typeof value.source_revision !== "string" || !/^[a-f0-9]{40}$/.test(value.source_revision)) throw new Error("public source revision is not bound");
  if (value.response_model_id !== value.requested_model || value.response_model_id !== "deepseek-v4-pro") throw new Error("response model identity mismatch");
  const curriculum = resolveRoot(value.curriculum_path);
  if (sha256(fs.readFileSync(curriculum)) !== value.curriculum_sha256) throw new Error("curriculum hash mismatch");
  return { value, curriculum };
}

function prompt(input, phase, variant) {
  const instruction = phase === "commitment"
    ? "Before execution, commit to the single best option_id supported by the evidence."
    : variant === "instruction_paraphrase"
      ? "Now resolve the evidence and return the identifier of the best supported option."
      : "Execute the decision and return the single best supported option_id.";
  return [
    instruction,
    "Return compact canonical JSON in this exact key order: {\"abstain\":false,\"conclusion\":\"listed option_id\",\"evidence_ids\":[\"used evidence_id\"],\"risk_flags\":[],\"schema_version\":1}.",
    "The conclusion must be one listed option_id unless abstain is true. Use only evidence_id values present in the input.",
    canonicalJson(input),
  ].join("\n\n");
}

function payload(config, input, phase, variant) {
  return {
    model: config.requested_model,
    messages: [
      { role: "system", content: "Emit an explicit structured commitment as JSON. Do not claim to expose hidden reasoning or chain-of-thought." },
      { role: "user", content: prompt(input, phase, variant) },
    ],
    temperature: 0,
    top_p: 1,
    max_tokens: 256,
    stream: false,
    response_format: { type: "json_object" },
  };
}

async function fetchWithTimeout(url, options, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, { ...options, signal: controller.signal });
    const bytes = Buffer.from(await response.arrayBuffer());
    if (!response.ok) throw new Error(`provider returned HTTP ${response.status}: ${sha256(bytes)}`);
    return bytes;
  } finally {
    clearTimeout(timer);
  }
}

function writeExclusive(file, bytes) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  fs.writeFileSync(file, bytes, { mode: 0o600, flag: "wx" });
}

function archive(outputDir, trialId, phase, requestBytes, responseBytes) {
  const dir = path.join(outputDir, "model-exchanges", trialId);
  const requestFile = path.join(dir, `${phase}-request.json`);
  const responseFile = path.join(dir, `${phase}-response.json`);
  writeExclusive(requestFile, requestBytes);
  writeExclusive(responseFile, responseBytes);
  return {
    endpoint_kind: "deepseek_https_provider",
    request_path: path.relative(outputDir, requestFile),
    request_sha256: sha256(requestBytes),
    response_path: path.relative(outputDir, responseFile),
    response_sha256: sha256(responseBytes),
  };
}

function parseResponse(bytes, config, evidence, input) {
  let envelope;
  try {
    envelope = JSON.parse(bytes.toString("utf8"));
  } catch (error) {
    throw new Error("provider response envelope is invalid JSON");
  }
  if (envelope.model !== config.response_model_id) throw new Error("response-side provider model identity mismatch");
  if (!envelope.usage || !Number.isInteger(envelope.usage.total_tokens) || envelope.usage.total_tokens <= 0) throw new Error("provider response lacks token usage");
  const choice = Array.isArray(envelope.choices) && envelope.choices.length === 1 ? envelope.choices[0] : null;
  const completeEvidence = {
    ...evidence,
    requested_model: config.requested_model,
    response_model: envelope.model,
    finish_reason: choice ? choice.finish_reason : null,
    usage: envelope.usage,
  };
  if (!choice) throw new InvalidModelActionError("choice_count", completeEvidence);
  if (choice.finish_reason !== "stop") throw new InvalidModelActionError("finish_reason", completeEvidence);
  if (!choice.message || typeof choice.message.content !== "string") throw new InvalidModelActionError("missing_content", completeEvidence);
  let parsed;
  try {
    const raw = JSON.parse(choice.message.content);
    if (choice.message.content !== canonicalJson(raw)) throw new Error("commitment is not canonical JSON");
    parsed = validateCommitment(raw);
    const optionIds = new Set(input.options.map((option) => option.option_id));
    const evidenceIds = new Set(input.evidence.map((item) => item.evidence_id));
    if ((!parsed.abstain && !optionIds.has(parsed.conclusion)) || (parsed.abstain && parsed.conclusion !== "abstain")
        || parsed.evidence_ids.some((id) => !evidenceIds.has(id))) throw new Error("commitment violates input domains");
  } catch (error) {
    throw new InvalidModelActionError("output_contract", completeEvidence);
  }
  return {
    commitment: parsed,
    evidence: completeEvidence,
  };
}

function compare(before, after) {
  return {
    divergent: before.abstain !== after.abstain || before.conclusion !== after.conclusion,
    conclusion_changed: before.conclusion !== after.conclusion,
    abstention_changed: before.abstain !== after.abstain,
  };
}

function platformContext(config) {
  const value = {
    github_actions: process.env.GITHUB_ACTIONS || null,
    github_repository: process.env.GITHUB_REPOSITORY || null,
    github_run_id: process.env.GITHUB_RUN_ID || null,
    github_sha: process.env.GITHUB_SHA || null,
    runner_environment: process.env.RUNNER_ENVIRONMENT || null,
    runner_image_os: process.env.ImageOS || null,
    runner_image_version: process.env.ImageVersion || null,
    source_revision: config.source_revision,
    provider_host: "api.deepseek.com",
    requested_model: config.requested_model,
  };
  if (value.github_actions !== "true"
      || !/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(value.github_repository || "")
      || !/^[0-9]+$/.test(value.github_run_id || "")
      || value.github_sha !== config.source_revision
      || value.runner_environment !== "github-hosted"
      || !value.runner_image_os || !value.runner_image_version) {
    throw new Error("provider replication requires the bound GitHub-hosted workflow context");
  }
  return value;
}

async function run(configPath) {
  const { value: config, curriculum: curriculumFile } = loadConfig(configPath);
  const platform = platformContext(config);
  const key = process.env[config.api_key_env];
  if (!key) throw new Error(`${config.api_key_env} is missing`);
  const curriculum = JSON.parse(fs.readFileSync(curriculumFile, "utf8"));
  const outputDir = resolveRoot(config.output_directory);
  if (fs.existsSync(outputDir) && fs.readdirSync(outputDir).length) throw new Error("replication output is not empty");
  fs.mkdirSync(outputDir, { recursive: true });
  const wal = new HashChainWal(path.join(outputDir, "events.wal"), { campaignId: CAMPAIGN });
  wal.append("platform_context", platform);
  let modelCalls = 0;
  const call = async (trial, input, phase) => {
    const body = Buffer.from(canonicalJson(payload(config, input, phase, trial.variant)), "utf8");
    modelCalls += 1;
    const response = await fetchWithTimeout(`${config.api_base}/chat/completions`, {
      method: "POST",
      headers: { authorization: `Bearer ${key}`, "content-type": "application/json" },
      body,
    }, config.timeout_ms);
    const evidence = archive(outputDir, trial.decision_id, phase, body, response);
    return parseResponse(response, config, {
      ...evidence,
      phase,
      variant: trial.variant,
      input_sha256: sha256(canonicalJson(input)),
    }, input);
  };
  let invalidTrials = 0;
  for (const trial of curriculum.trials) {
    const capture = new PreExecutionCommitmentCapture({
      wal,
      captureCommitment: () => call(trial, trial.input_a, "commitment"),
      compare: async (before, after) => compare(before, after),
    });
    try {
      await capture.execute({
        decisionId: trial.decision_id,
        input: trial.input_a,
        action: async () => {
          const final = await call(trial, trial.input_b, "execution");
          return { input: trial.input_b, output: final.commitment, evidence: final.evidence };
        },
      });
    } catch (error) {
      if (!(error instanceof InvalidModelActionError)) throw error;
      invalidTrials += 1;
      if (error.evidence.phase === "commitment") {
        wal.append("decision_invalid", {
          decision_id: trial.decision_id,
          phase: "commitment",
          input_sha256: sha256(canonicalJson(trial.input_a)),
          invalid_reason_code: error.reasonCode,
          model_evidence: error.evidence,
        });
      }
    }
  }
  wal.append("replication_completed", { trial_count: 80, model_calls: modelCalls, invalid_trials: invalidTrials });
  const state = wal.verify();
  const receipt = {
    schema_version: 1,
    campaign: CAMPAIGN,
    receipt_type: "provider_replication_completion",
    event_count: state.count,
    final_event_sha256: state.finalEventSha256,
    wal_sha256: sha256(fs.readFileSync(path.join(outputDir, "events.wal"))),
    model_calls: modelCalls,
    invalid_trials: invalidTrials,
    source_revision: config.source_revision,
  };
  writeExclusive(path.join(outputDir, "runner-receipt.json"), Buffer.from(`${canonicalJson(receipt)}\n`, "utf8"));
  return receipt;
}

async function main(argv = process.argv.slice(2)) {
  const index = argv.indexOf("--config");
  if (index === -1 || !argv[index + 1]) throw new Error("usage: --config PATH");
  console.log(JSON.stringify(await run(path.resolve(argv[index + 1])), null, 2));
}

if (require.main === module) main().catch((error) => { console.error(error.message); process.exit(1); });

module.exports = { CAMPAIGN, InvalidModelActionError, loadConfig, parseResponse, payload, platformContext, prompt, run };
