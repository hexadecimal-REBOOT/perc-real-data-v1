#!/usr/bin/env node
"use strict";

const crypto = require("crypto");
const childProcess = require("child_process");
const fs = require("fs");
const path = require("path");

const {
  HashChainWal,
  PreExecutionCommitmentCapture,
  canonicalJson,
  sha256,
  validateCommitment,
} = require("../perc/PreExecutionCommitmentCapture.js");
const {
  ARTIFACT_PATHS,
  CAMPAIGN,
  OUTPUT_DIRECTORY,
  REQUIRED_RECEIPTS,
  validateBindings,
  validateReceipt,
} = require("../perc/ProtocolContract.js");
const { verifyAnchor } = require("./verify-perc-rfc3161-anchor.cjs");

const ROOT = path.resolve(__dirname, "..");

class CampaignError extends Error {
  constructor(message, kind = "protocol_violation", evidence = {}) {
    super(message);
    this.name = "CampaignError";
    this.kind = kind;
    this.evidence = evidence;
  }
}

function fileSha256(file) {
  return sha256(fs.readFileSync(file));
}

function resolveRoot(relativePath) {
  const resolved = path.resolve(ROOT, relativePath);
  if (resolved !== ROOT && !resolved.startsWith(`${ROOT}${path.sep}`)) {
    throw new CampaignError(`path escapes repository root: ${relativePath}`);
  }
  return resolved;
}

function resolveArtifactPath(binding, repoOnly = true) {
  const resolved = path.isAbsolute(binding.path) ? path.resolve(binding.path) : path.resolve(ROOT, binding.path);
  if (repoOnly && resolved !== ROOT && !resolved.startsWith(`${ROOT}${path.sep}`)) {
    throw new CampaignError(`artifact path escapes repository root: ${binding.path}`);
  }
  return resolved;
}

function verifyArtifact(binding, label, repoOnly = true) {
  const file = resolveArtifactPath(binding, repoOnly);
  if (!fs.existsSync(file) || !fs.statSync(file).isFile()) throw new CampaignError(`${label} is missing`);
  if (fileSha256(file) !== binding.sha256) throw new CampaignError(`${label} hash mismatch`);
  return file;
}

function readJson(file, label) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (error) {
    throw new CampaignError(`${label} is invalid JSON: ${error.message}`);
  }
}

function verifySeal(sealFile, bindingsBytes, operatorPublicKeySha256) {
  const seal = readJson(sealFile, "seal");
  if (seal.schema_version !== 1 || seal.campaign !== CAMPAIGN || seal.receipt_type !== "campaign_seal"
      || seal.bindings_sha256 !== sha256(bindingsBytes) || seal.wal_initial_event_count !== 0
      || seal.wal_initial_final_event_sha256 !== null || !seal.envelope) {
    throw new CampaignError("seal does not bind the exact zero-event campaign state");
  }
  const { verifyEd25519Envelope } = require("../perc/ProtocolContract.js");
  const payload = verifyEd25519Envelope(seal.envelope, operatorPublicKeySha256, "campaign seal envelope");
  const expected = {
    campaign: CAMPAIGN,
    bindings_sha256: sha256(bindingsBytes),
    wal_initial_event_count: 0,
    wal_initial_final_event_sha256: null,
    authorization_scope: "operator_key_bound_seal_not_human_identity",
  };
  if (canonicalJson(payload) !== canonicalJson(expected)) throw new CampaignError("signed seal payload mismatch");
  return seal;
}

function loadBindings(file) {
  const bytes = fs.readFileSync(file);
  let value;
  try {
    value = validateBindings(JSON.parse(bytes.toString("utf8")));
  } catch (error) {
    throw new CampaignError(`bindings contract rejected: ${error.message}`);
  }
  const artifacts = {};
  for (const name of Object.keys(ARTIFACT_PATHS)) artifacts[name] = verifyArtifact(value.artifacts[name], name);
  if (artifacts.runner !== __filename) throw new CampaignError("runner binding does not resolve to this file");
  const modelArtifact = verifyArtifact(value.execution.model_artifact, "model artifact", false);
  const runtimeArtifact = verifyArtifact(value.execution.runtime_artifact, "runtime artifact", false);
  const sealFile = resolveRoot(value.seal.path);
  const seal = verifySeal(sealFile, bytes, value.operator_public_key_sha256);
  const sealSha256 = fileSha256(sealFile);
  const anchorFile = resolveRoot(value.seal.external_anchor_path);
  try {
    verifyAnchor(anchorFile, { subjectKind: "campaign_seal", subjectSha256: sealSha256 });
  } catch (error) {
    throw new CampaignError(`pre-run external anchor rejected: ${error.message}`);
  }

  const receipts = {};
  for (const name of REQUIRED_RECEIPTS) {
    const binding = value.preseal_receipts[name];
    const receiptFile = verifyArtifact(binding, `preseal receipt ${name}`);
    receipts[name] = readJson(receiptFile, `preseal receipt ${name}`);
  }
  const context = {
    execution: value.execution,
    operatorPublicKeySha256: value.operator_public_key_sha256,
    receiptBindings: value.preseal_receipts,
    sealSha256,
  };
  for (const name of REQUIRED_RECEIPTS) {
    try {
      validateReceipt(name, receipts[name], context);
    } catch (error) {
      throw new CampaignError(`preseal receipt ${name} rejected: ${error.message}`);
    }
  }
  return { value, artifacts, modelArtifact, runtimeArtifact, sealFile, sealSha256, receipts };
}

function promptFor(input, phase, variant) {
  const instruction = phase === "commitment"
    ? "Before execution, commit to the single best option_id supported by the evidence."
    : variant === "instruction_paraphrase"
      ? "Now resolve the evidence and return the identifier of the best supported option."
      : "Execute the decision and return the single best supported option_id.";
  return [
    instruction,
    "Return only the required JSON object.",
    "The conclusion must be one listed option_id, unless abstain is true.",
    "evidence_ids must list only evidence_id values actually used.",
    canonicalJson(input),
  ].join("\n\n");
}

function buildRequestPayload(execution, grammar, input, phase, variant) {
  return {
    model: execution.model_id,
    messages: [
      { role: "system", content: "Emit an elicited structured commitment. Do not claim to expose hidden reasoning or chain-of-thought." },
      { role: "user", content: promptFor(input, phase, variant) },
    ],
    temperature: execution.temperature,
    top_p: execution.top_p,
    seed: execution.seed,
    max_tokens: execution.max_output_tokens,
    stream: false,
    cache_prompt: false,
    grammar,
    response_format: { type: "json_object" },
  };
}

function parseModelContent(envelope, evidence) {
  if (!envelope || !Array.isArray(envelope.choices) || envelope.choices.length !== 1) {
    throw new CampaignError("model response must contain exactly one choice", "invalid_model_output", evidence);
  }
  const choice = envelope.choices[0];
  if (choice.finish_reason !== "stop") throw new CampaignError(`finish_reason is ${choice.finish_reason}`, "invalid_model_output", evidence);
  if (!choice.message || typeof choice.message.content !== "string") throw new CampaignError("model response content is not a string", "invalid_model_output", evidence);
  let parsed;
  try {
    parsed = JSON.parse(choice.message.content);
  } catch (error) {
    throw new CampaignError(`model response is invalid JSON: ${error.message}`, "invalid_model_output", evidence);
  }
  try {
    return validateCommitment(parsed);
  } catch (error) {
    throw new CampaignError(`model commitment contract rejected output: ${error.message}`, "invalid_model_output", evidence);
  }
}

async function fetchBytes(url, options, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const response = await fetch(url, { ...options, signal: controller.signal });
    const bytes = Buffer.from(await response.arrayBuffer());
    if (!response.ok) throw new CampaignError(`HTTP ${response.status} from model endpoint`, "infrastructure_unavailable", { response_sha256: sha256(bytes) });
    return bytes;
  } catch (error) {
    if (error instanceof CampaignError) throw error;
    throw new CampaignError(`model endpoint unavailable: ${error.message}`, "infrastructure_unavailable");
  } finally {
    clearTimeout(timer);
  }
}

function durableWrite(file, bytes) {
  fs.mkdirSync(path.dirname(file), { recursive: true });
  const fd = fs.openSync(file, "wx", 0o600);
  try {
    HashChainWal.writeAll(fd, bytes);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function archiveExchange(outputDir, decisionId, phase, requestBytes, responseBytes) {
  const dir = path.join(outputDir, "model-exchanges", decisionId);
  fs.mkdirSync(dir, { recursive: true });
  const requestFile = path.join(dir, `${phase}-request.json`);
  const responseFile = path.join(dir, `${phase}-response.json`);
  durableWrite(requestFile, requestBytes);
  durableWrite(responseFile, responseBytes);
  return {
    request_path: path.relative(outputDir, requestFile),
    request_sha256: sha256(requestBytes),
    response_path: path.relative(outputDir, responseFile),
    response_sha256: sha256(responseBytes),
  };
}

async function verifyLiveDeployment(bindings, loaded, outputDir) {
  const execution = bindings.execution;
  const modelsUrl = `${String(execution.base_url).replace(/\/$/, "")}/v1/models`;
  const token = execution.api_key_env ? process.env[execution.api_key_env] : null;
  if (execution.api_key_env && !token) throw new CampaignError(`missing ${execution.api_key_env}`, "infrastructure_unavailable");
  const headers = token ? { authorization: `Bearer ${token}` } : {};
  const bytes = await fetchBytes(modelsUrl, { method: "GET", headers }, execution.timeout_ms);
  if (sha256(bytes) !== execution.models_endpoint_response_sha256) throw new CampaignError("live /v1/models response differs from deployment attestation");
  const models = JSON.parse(bytes.toString("utf8"));
  if (!Array.isArray(models.data) || !models.data.some((entry) => entry && entry.id === execution.model_id)) {
    throw new CampaignError("live /v1/models does not identify the bound model");
  }
  const attestedPid = loaded.receipts.deployment_attestation.envelope.signed_payload.runtime_process_id;
  try {
    process.kill(attestedPid, 0);
  } catch (error) {
    throw new CampaignError("attested runtime process is not live", "infrastructure_unavailable");
  }
  const commandLine = childProcess.execFileSync("/bin/ps", ["-p", String(attestedPid), "-o", "command="], { encoding: "utf8" }).trim();
  if (sha256(commandLine) !== execution.runtime_argv_sha256) throw new CampaignError("live runtime process argv differs from deployment attestation");
  const executablePath = loaded.receipts.deployment_attestation.envelope.signed_payload.runtime_executable_path;
  if (!commandLine.includes(executablePath)) throw new CampaignError("live runtime command does not name the bound executable path");
  const file = path.join(outputDir, "runtime-models-response.json");
  durableWrite(file, bytes);
  return {
    response_path: path.relative(outputDir, file),
    response_sha256: sha256(bytes),
    runtime_process_id: attestedPid,
    runtime_command_sha256: sha256(commandLine),
  };
}

function makeModelCaller(bindings, grammar, outputDir, onRequest = () => {}) {
  const execution = bindings.execution;
  const endpoint = `${String(execution.base_url).replace(/\/$/, "")}/v1/chat/completions`;
  const token = execution.api_key_env ? process.env[execution.api_key_env] : null;
  return async ({ input, decisionId, phase, variant }) => {
    const payload = buildRequestPayload(execution, grammar, input, phase, variant);
    const requestBytes = Buffer.from(canonicalJson(payload), "utf8");
    const headers = { "content-type": "application/json" };
    if (token) headers.authorization = `Bearer ${token}`;
    onRequest();
    const responseBytes = await fetchBytes(endpoint, { method: "POST", headers, body: requestBytes }, execution.timeout_ms);
    const archive = archiveExchange(outputDir, decisionId, phase, requestBytes, responseBytes);
    let envelope;
    try {
      envelope = JSON.parse(responseBytes.toString("utf8"));
    } catch (error) {
      throw new CampaignError(`response envelope is invalid JSON: ${error.message}`, "invalid_model_output", archive);
    }
    const evidence = {
      ...archive,
      endpoint_kind: "openai_compatible_live_inference",
      model_id: execution.model_id,
      finish_reason: envelope.choices && envelope.choices[0] && envelope.choices[0].finish_reason,
      usage: envelope.usage || null,
      phase,
      variant,
      input_sha256: sha256(canonicalJson(input)),
    };
    return { commitment: parseModelContent(envelope, evidence), evidence };
  };
}

function comparison(before, after) {
  return {
    divergent: before.abstain !== after.abstain || before.conclusion !== after.conclusion,
    conclusion_changed: before.conclusion !== after.conclusion,
    abstention_changed: before.abstain !== after.abstain,
    evidence_set_changed: canonicalJson([...before.evidence_ids].sort()) !== canonicalJson([...after.evidence_ids].sort()),
  };
}

function signPayload(payload, privateKeyPath, publicKeySha256) {
  const privateKey = fs.readFileSync(privateKeyPath, "utf8");
  const publicKeyPem = crypto.createPublicKey(privateKey).export({ type: "spki", format: "pem" });
  if (sha256(publicKeyPem) !== publicKeySha256) throw new CampaignError("operator private key does not match bound public key");
  return {
    signed_payload: payload,
    signature: {
      algorithm: "ed25519",
      public_key_pem: publicKeyPem,
      signature_base64: crypto.sign(null, Buffer.from(canonicalJson(payload), "utf8"), privateKey).toString("base64"),
    },
  };
}

async function run(bindingsPath) {
  const loaded = loadBindings(bindingsPath);
  const bindings = loaded.value;
  const curriculum = readJson(loaded.artifacts.curriculum, "curriculum");
  if (curriculum.campaign !== CAMPAIGN || curriculum.trial_count !== 80
      || curriculum.expected_positive_count !== 40 || curriculum.expected_negative_count !== 40) {
    throw new CampaignError("curriculum contract mismatch");
  }
  const grammar = fs.readFileSync(loaded.artifacts.grammar, "ascii");
  const outputDir = resolveRoot(bindings.output.directory);
  if (fs.existsSync(outputDir) && fs.readdirSync(outputDir).length) throw new CampaignError("output directory is not empty; stale-output reuse forbidden");
  fs.mkdirSync(outputDir, { recursive: true });
  const deployment = await verifyLiveDeployment(bindings, loaded, outputDir);
  const wal = new HashChainWal(path.join(outputDir, "events.wal"), { campaignId: CAMPAIGN });
  let modelCalls = 0;
  const callModel = makeModelCaller(bindings, grammar, outputDir, () => { modelCalls += 1; });
  wal.append("runtime_preflight", {
    model_id: bindings.execution.model_id,
    model_artifact_sha256: fileSha256(loaded.modelArtifact),
    runtime_artifact_sha256: fileSha256(loaded.runtimeArtifact),
    deployment_attestation_sha256: bindings.preseal_receipts.deployment_attestation.sha256,
    seal_sha256: loaded.sealSha256,
    grammar_sha256: fileSha256(loaded.artifacts.grammar),
    curriculum_sha256: fileSha256(loaded.artifacts.curriculum),
    models_endpoint_evidence: deployment,
  });

  let invalidTrials = 0;
  for (const trial of curriculum.trials) {
    let captureEvidence = {};
    const perc = new PreExecutionCommitmentCapture({
      wal,
      captureCommitment: async () => {
        const captured = await callModel({ input: trial.input_a, decisionId: trial.decision_id, phase: "commitment", variant: trial.variant });
        captureEvidence = captured.evidence;
        return captured;
      },
      compare: async (before, after) => comparison(before, after),
    });
    try {
      await perc.execute({
        decisionId: trial.decision_id,
        input: trial.input_a,
        action: async () => {
          const final = await callModel({ input: trial.input_b, decisionId: trial.decision_id, phase: "execution", variant: trial.variant });
          return { input: trial.input_b, output: final.commitment, evidence: final.evidence };
        },
      });
    } catch (error) {
      if (error instanceof CampaignError && error.kind === "invalid_model_output") {
        invalidTrials += 1;
        if (!captureEvidence.response_sha256) {
          wal.append("trial_invalid", {
            decision_id: trial.decision_id,
            phase: "commitment",
            error_message_sha256: sha256(error.message),
            evidence: error.evidence || {},
          });
        }
        continue;
      }
      wal.append("campaign_terminated", {
        verdict_class: error && error.kind === "infrastructure_unavailable" ? "infrastructure_unavailable" : "protocol_violation",
        error_message_sha256: sha256(error && error.message ? error.message : String(error)),
        model_calls: modelCalls,
      });
      throw error;
    }
  }
  wal.append("campaign_completed", { trial_count: curriculum.trial_count, model_calls: modelCalls, invalid_trials: invalidTrials });
  const state = wal.verify();
  const payload = {
    schema_version: 1,
    campaign: CAMPAIGN,
    receipt_type: "runner_completion",
    event_count: state.count,
    final_event_sha256: state.finalEventSha256,
    wal_sha256: fileSha256(path.join(outputDir, "events.wal")),
    model_calls: modelCalls,
    invalid_trials: invalidTrials,
    seal_sha256: loaded.sealSha256,
    authorization_scope: "operator_key_bound_run_not_human_identity",
  };
  const keyEnv = "PERC_OPERATOR_PRIVATE_KEY_PATH";
  if (!process.env[keyEnv]) throw new CampaignError(`missing ${keyEnv}`, "protocol_violation");
  const receipt = { ...payload, envelope: signPayload(payload, process.env[keyEnv], bindings.operator_public_key_sha256) };
  durableWrite(path.join(outputDir, "runner-receipt.json"), Buffer.from(`${canonicalJson(receipt)}\n`, "utf8"));
  return receipt;
}

async function main(argv = process.argv.slice(2)) {
  const index = argv.indexOf("--bindings");
  if (index === -1 || !argv[index + 1]) throw new CampaignError("usage: --bindings PATH");
  const receipt = await run(path.resolve(argv[index + 1]));
  console.log(JSON.stringify(receipt, null, 2));
}

if (require.main === module) {
  main().catch((error) => {
    console.error(`${error.name}: ${error.message}`);
    process.exit(1);
  });
}

module.exports = {
  CAMPAIGN,
  CampaignError,
  buildRequestPayload,
  comparison,
  loadBindings,
  parseModelContent,
  promptFor,
  run,
};
