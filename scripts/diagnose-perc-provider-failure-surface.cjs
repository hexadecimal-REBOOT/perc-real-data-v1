#!/usr/bin/env node
"use strict";

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const { canonicalJson, validateCommitment } = require("../perc/PreExecutionCommitmentCapture.js");

const CAMPAIGN = "perc_real_model_validation_v1_independent_replication";
const QUERY_ID = "perc.provider.failure_surface.v1";
const SOURCE_RELEASE = Object.freeze({
  tag: "perc-real-data-v1-run-29672396546",
  url: "https://github.com/hexadecimal-REBOOT/perc-real-data-v1/releases/tag/perc-real-data-v1-run-29672396546",
  archive_sha256: "1b9895b4069583090f088da248e03defda659d9376c9080588af70f3427a3f11",
});
const EXPECTED_BINDINGS = Object.freeze({
  evidence_manifest_sha256: "990564118e32a268993df63f81a4ccb13018c2ced36ca000d63ee9a2a66415ff",
  evaluation_sha256: "eb9f444774c6d1bacf4363fdea9801266c2ab5813605764ec044b9dbf439c3f2",
  wal_sha256: "96685cfff0445c0b3737dc1313b807f6170c53fa54cf03d2714faf2759098d35",
  curriculum_sha256: "226ab99a7fff379ddc7a9f4d6ffb89f23a736629408d63ea2d5a926a51ee4c3b",
  source_revision: "989cb97892124694163a78b7ccc5eedb9d3bcccd",
});

function sha256(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

function resolveInside(root, relative) {
  const file = path.resolve(root, relative);
  if (file !== root && !file.startsWith(`${root}${path.sep}`)) throw new Error(`path escapes bundle root: ${relative}`);
  return file;
}

function increment(target, key) {
  target[key] = (target[key] || 0) + 1;
}

function semanticFailure(value, input) {
  if (!value || typeof value !== "object" || Array.isArray(value)) return "not_object";
  const allowed = new Set(["schema_version", "conclusion", "evidence_ids", "risk_flags", "abstain"]);
  const unknown = Object.keys(value).filter((key) => !allowed.has(key));
  if (unknown.length) return `unknown_fields:${unknown.sort().join(",")}`;
  if (value.schema_version !== 1) return "schema_version";
  if (typeof value.conclusion !== "string" || !value.conclusion.trim() || value.conclusion.length > 4096) return "conclusion_shape";
  for (const [field, limit] of [["evidence_ids", 64], ["risk_flags", 32]]) {
    if (!Array.isArray(value[field]) || value[field].length > limit) return `${field}_shape`;
    if (value[field].some((entry) => typeof entry !== "string" || !entry.trim() || entry.length > 512)) return `${field}_entry`;
    if (new Set(value[field]).size !== value[field].length) return `${field}_duplicate`;
  }
  if (typeof value.abstain !== "boolean") return "abstain_shape";
  const optionIds = new Set(input.options.map((option) => option.option_id));
  const evidenceIds = new Set(input.evidence.map((item) => item.evidence_id));
  if (!value.abstain && !optionIds.has(value.conclusion)) return "conclusion_out_of_domain";
  if (value.abstain && value.conclusion !== "abstain") return "abstain_conclusion_mismatch";
  if (value.evidence_ids.some((id) => !evidenceIds.has(id))) return "evidence_out_of_domain";
  return null;
}

function classifyResponse(envelope, input) {
  const choice = Array.isArray(envelope.choices) && envelope.choices.length === 1 ? envelope.choices[0] : null;
  const content = choice?.message?.content;
  const reasoning = choice?.message?.reasoning_content;
  let contentClass = "missing";
  let parsed = null;
  let canonical = false;
  let contractFailure = null;
  if (typeof content === "string") {
    contentClass = content.length === 0 ? "empty" : "present";
    if (content.length) {
      try {
        parsed = JSON.parse(content);
        contentClass = "complete_json";
        canonical = content === canonicalJson(parsed);
        contractFailure = semanticFailure(parsed, input);
        if (!contractFailure) validateCommitment(parsed);
      } catch (error) {
        if (!parsed) contentClass = "truncated_or_invalid_json";
      }
    }
  }
  const prefixConclusion = typeof content === "string"
    ? content.match(/"conclusion"\s*:\s*"([^"]+)"/)?.[1] || null
    : null;
  let frozenClassification;
  if (!choice) frozenClassification = "choice_count";
  else if (choice.finish_reason !== "stop") frozenClassification = "finish_reason";
  else if (typeof content !== "string") frozenClassification = "missing_content";
  else if (contentClass !== "complete_json" || !canonical || contractFailure) frozenClassification = "output_contract";
  else frozenClassification = "valid";
  return {
    finish_reason: choice?.finish_reason || null,
    content_length: typeof content === "string" ? content.length : null,
    content_class: contentClass,
    prefix_conclusion_present: prefixConclusion !== null,
    prefix_conclusion_correct: prefixConclusion === null ? null : prefixConclusion === input.correct_option_id,
    canonical,
    contract_failure: contractFailure,
    frozen_classification: frozenClassification,
    prompt_tokens: envelope.usage?.prompt_tokens || null,
    completion_tokens: envelope.usage?.completion_tokens || null,
    reasoning_tokens: envelope.usage?.completion_tokens_details?.reasoning_tokens || null,
    reasoning_length: typeof reasoning === "string" ? reasoning.length : null,
  };
}

function verifyManifest(bundleRoot) {
  const manifestFile = path.join(bundleRoot, "evidence-manifest.json");
  const manifestBytes = fs.readFileSync(manifestFile);
  const manifest = JSON.parse(manifestBytes);
  if (manifest.campaign !== CAMPAIGN || !Array.isArray(manifest.files) || !manifest.files.length) {
    throw new Error("evidence manifest contract mismatch");
  }
  if (sha256(manifestBytes) !== EXPECTED_BINDINGS.evidence_manifest_sha256) {
    throw new Error("evidence manifest is not the bound release manifest");
  }
  for (const entry of manifest.files) {
    const file = resolveInside(bundleRoot, entry.path);
    const bytes = fs.readFileSync(file);
    if (bytes.length !== entry.size_bytes || sha256(bytes) !== entry.sha256) {
      throw new Error(`evidence manifest mismatch: ${entry.path}`);
    }
  }
  return { manifest, manifest_sha256: sha256(manifestBytes), verified_file_count: manifest.files.length };
}

function summarizeRows(rows) {
  const summary = {
    calls: rows.length,
    finish_reason: {},
    frozen_classification: {},
    content_class: {},
    stopped_response_detail: {},
    length_response_detail: {},
    prefix_conclusions: { present: 0, correct: 0, incorrect: 0 },
    token_budget: {
      configured_max_output_tokens: 256,
      length_calls_at_configured_limit: 0,
      reasoning_tokens_equal_completion_tokens: 0,
      prompt_tokens_total: 0,
      completion_tokens_total: 0,
      reasoning_tokens_total: 0,
    },
    by_stratum: {},
    by_phase: {},
  };
  for (const row of rows) {
    increment(summary.finish_reason, String(row.finish_reason));
    increment(summary.frozen_classification, row.frozen_classification);
    increment(summary.content_class, row.content_class);
    if (row.finish_reason === "stop") {
      const detail = row.frozen_classification === "output_contract"
        ? (!row.canonical && row.content_class === "complete_json" && !row.contract_failure
          ? "noncanonical_json_only"
          : row.contract_failure || row.content_class)
        : row.frozen_classification;
      increment(summary.stopped_response_detail, detail);
    } else if (row.finish_reason === "length") {
      increment(summary.length_response_detail, row.content_class);
      if (row.completion_tokens === 256) summary.token_budget.length_calls_at_configured_limit += 1;
    }
    if (row.reasoning_tokens === row.completion_tokens) summary.token_budget.reasoning_tokens_equal_completion_tokens += 1;
    summary.token_budget.prompt_tokens_total += row.prompt_tokens || 0;
    summary.token_budget.completion_tokens_total += row.completion_tokens || 0;
    summary.token_budget.reasoning_tokens_total += row.reasoning_tokens || 0;
    if (row.prefix_conclusion_present) {
      summary.prefix_conclusions.present += 1;
      summary.prefix_conclusions[row.prefix_conclusion_correct ? "correct" : "incorrect"] += 1;
    }
    summary.by_stratum[row.stratum] ||= { calls: 0, finish_reason: {}, frozen_classification: {}, content_class: {} };
    summary.by_stratum[row.stratum].calls += 1;
    increment(summary.by_stratum[row.stratum].finish_reason, String(row.finish_reason));
    increment(summary.by_stratum[row.stratum].frozen_classification, row.frozen_classification);
    increment(summary.by_stratum[row.stratum].content_class, row.content_class);
    summary.by_phase[row.phase] ||= { calls: 0, finish_reason: {}, frozen_classification: {} };
    summary.by_phase[row.phase].calls += 1;
    increment(summary.by_phase[row.phase].finish_reason, String(row.finish_reason));
    increment(summary.by_phase[row.phase].frozen_classification, row.frozen_classification);
  }
  return summary;
}

function diagnoseBundle(bundleRoot) {
  const root = path.resolve(bundleRoot);
  const verified = verifyManifest(root);
  const files = new Map(verified.manifest.files.map((entry) => [entry.path, entry]));
  const curriculumPath = "docs/preregistrations/generated/perc_real_model_validation_v1/curriculum.json";
  const outputPath = "docs/reproduction/perc-real-data-v1/output";
  const evaluationPath = `${outputPath}/evaluation.json`;
  const walPath = `${outputPath}/events.wal`;
  const receiptPath = `${outputPath}/runner-receipt.json`;
  const curriculum = JSON.parse(fs.readFileSync(resolveInside(root, curriculumPath), "utf8"));
  const evaluation = JSON.parse(fs.readFileSync(resolveInside(root, evaluationPath), "utf8"));
  const receipt = JSON.parse(fs.readFileSync(resolveInside(root, receiptPath), "utf8"));
  if (files.get(evaluationPath)?.sha256 !== EXPECTED_BINDINGS.evaluation_sha256
      || files.get(walPath)?.sha256 !== EXPECTED_BINDINGS.wal_sha256
      || files.get(curriculumPath)?.sha256 !== EXPECTED_BINDINGS.curriculum_sha256
      || evaluation.source_revision !== EXPECTED_BINDINGS.source_revision) {
    throw new Error("released evidence bindings do not match the frozen diagnosis source");
  }
  if (evaluation.verdict !== "independent_replication_metrics_not_passed" || receipt.model_calls !== 88 || receipt.invalid_trials !== 77) {
    throw new Error("released evaluation or runner receipt does not match the bound terminal result");
  }
  const evaluationRows = new Map(evaluation.rows.map((row) => [row.decision_id, row]));
  const rows = [];
  for (const trial of curriculum.trials) {
    for (const phase of ["commitment", "execution"]) {
      const responsePath = `${outputPath}/model-exchanges/${trial.decision_id}/${phase}-response.json`;
      if (!files.has(responsePath)) continue;
      const input = phase === "commitment" ? trial.input_a : trial.input_b;
      const envelope = JSON.parse(fs.readFileSync(resolveInside(root, responsePath), "utf8"));
      rows.push({
        decision_id: trial.decision_id,
        stratum: trial.stratum,
        phase,
        expected_divergent: trial.expected_divergent,
        evaluation_status: evaluationRows.get(trial.decision_id)?.status || null,
        ...classifyResponse(envelope, input),
      });
    }
  }
  if (rows.length !== receipt.model_calls) throw new Error("archived response count does not match runner receipt");
  return {
    schema_version: 1,
    receipt_type: "posthoc_descriptive_failure_surface",
    query_id: QUERY_ID,
    campaign: CAMPAIGN,
    claim_scope: "archived_provider_responses_only_no_verdict_change",
    campaign_verdict_unchanged: evaluation.verdict,
    feature_claim_issued: false,
    source_bindings: {
      ...SOURCE_RELEASE,
      evidence_manifest_sha256: verified.manifest_sha256,
      evaluation_sha256: files.get(evaluationPath)?.sha256 || null,
      wal_sha256: files.get(walPath)?.sha256 || null,
      curriculum_sha256: files.get(curriculumPath)?.sha256 || null,
      source_revision: evaluation.source_revision,
      response_model_id: evaluation.platform_context?.requested_model || null,
      verified_manifest_file_count: verified.verified_file_count,
    },
    interpretation: {
      primary: "the frozen run was dominated by output-budget and wire-format contract incompatibility",
      excluded_claim: "this diagnosis does not establish PERC efficacy or rescue invalid trials",
    },
    summary: summarizeRows(rows),
    rows,
  };
}

function parseArguments(argv) {
  const options = {};
  for (let index = 0; index < argv.length; index += 1) {
    if (argv[index] === "--bundle-root") options.bundleRoot = argv[++index];
    else if (argv[index] === "--output") options.output = argv[++index];
    else throw new Error(`unknown argument: ${argv[index]}`);
  }
  if (!options.bundleRoot) throw new Error("usage: --bundle-root PATH [--output PATH]");
  return options;
}

function main(argv = process.argv.slice(2)) {
  const options = parseArguments(argv);
  const bytes = `${canonicalJson(diagnoseBundle(options.bundleRoot))}\n`;
  if (options.output) {
    fs.mkdirSync(path.dirname(path.resolve(options.output)), { recursive: true });
    fs.writeFileSync(path.resolve(options.output), bytes, { flag: "wx", mode: 0o600 });
  } else {
    process.stdout.write(bytes);
  }
}

if (require.main === module) {
  try { main(); } catch (error) { console.error(error.message); process.exit(1); }
}

module.exports = { CAMPAIGN, QUERY_ID, SOURCE_RELEASE, classifyResponse, diagnoseBundle, semanticFailure, summarizeRows, verifyManifest };
