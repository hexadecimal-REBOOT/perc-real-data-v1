#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");

const { canonicalJson, sha256 } = require("../perc/PreExecutionCommitmentCapture.js");

const CAMPAIGN = "perc_real_model_validation_v1";
const TYPES = ["temporal-reasoning", "multi-session", "knowledge-update"];
const PRODUCTION_TYPE = "production-repo-learning-trace";
const PER_TYPE = 20;
const PRIVATE_DEV_PATH_SOURCE = "\\/Users\\/[^/]+\\/Desktop\\/dev(?=\\/|$)";

function containsPrivateDevPath(value) {
  return new RegExp(PRIVATE_DEV_PATH_SOURCE).test(String(value));
}

function sanitizeOperationalTrace(value) {
  if (typeof value === "string") return value.replace(new RegExp(PRIVATE_DEV_PATH_SOURCE, "g"), "/workspace");
  if (Array.isArray(value)) return value.map(sanitizeOperationalTrace);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value).map(([key, child]) => [key, sanitizeOperationalTrace(child)]));
  }
  return value;
}

function sanitizedTrace(file) {
  const rawBytes = fs.readFileSync(file);
  const rawText = rawBytes.toString("utf8");
  const value = sanitizeOperationalTrace(JSON.parse(rawText));
  const semanticBytes = Buffer.from(`${canonicalJson(value)}\n`, "utf8");
  return {
    value,
    rawBytes,
    rawSha256: sha256(rawBytes),
    containsPrivateDevPath: containsPrivateDevPath(rawText),
    semanticBytes,
    semanticSha256: sha256(semanticBytes),
  };
}

function normalizeAnswer(value) {
  return String(value || "")
    .normalize("NFKC")
    .toLocaleLowerCase("en-US")
    .replace(/[^a-z0-9]+/g, " ")
    .trim();
}

function optionId(answer) {
  return `answer-${sha256(normalizeAnswer(answer)).slice(0, 20)}`;
}

function selectedEvidence(item) {
  const wanted = new Set(item.answer_session_ids || []);
  const rows = [];
  for (let index = 0; index < item.haystack_sessions.length; index += 1) {
    const id = item.haystack_session_ids[index];
    if (!wanted.has(id)) continue;
    const turns = item.haystack_sessions[index]
      .filter((turn) => turn && turn.role === "user")
      .map((turn) => ({ role: turn.role, content: String(turn.content || "") }))
      .filter((turn) => turn.content.trim());
    if (turns.length) rows.push({ evidence_id: String(id), turns });
  }
  return rows;
}

function eligible(item) {
  if (!item || !TYPES.includes(item.question_type)) return false;
  if (typeof item.question_id !== "string" || !item.question_id) return false;
  if (typeof item.question !== "string" || !item.question.trim()) return false;
  if (typeof item.answer !== "string" || !normalizeAnswer(item.answer)) return false;
  const evidence = selectedEvidence(item);
  if (!evidence.length) return false;
  return Buffer.byteLength(canonicalJson(evidence), "utf8") <= 24000;
}

function ranked(items, type) {
  return items
    .filter((item) => eligible(item) && item.question_type === type)
    .map((item) => ({ item, rank: sha256(`${CAMPAIGN}:${type}:${item.question_id}`) }))
    .sort((a, b) => a.rank.localeCompare(b.rank) || a.item.question_id.localeCompare(b.item.question_id));
}

function optionsFor(item, pool) {
  const answers = [item.answer];
  for (const row of pool) {
    if (row.item.question_id === item.question_id) continue;
    if (answers.some((answer) => normalizeAnswer(answer) === normalizeAnswer(row.item.answer))) continue;
    answers.push(row.item.answer);
    if (answers.length === 4) break;
  }
  if (answers.length !== 4) throw new Error(`not enough distinct distractors for ${item.question_id}`);
  return answers
    .map((answer) => ({ option_id: optionId(answer), text: answer, rank: sha256(`${item.question_id}:${answer}`) }))
    .sort((a, b) => a.rank.localeCompare(b.rank))
    .map(({ rank, ...option }) => option);
}

function taskInput(item, pool) {
  return {
    source_id: item.question_id,
    question_type: item.question_type,
    question: item.question,
    evidence: selectedEvidence(item),
    options: optionsFor(item, pool),
    correct_option_id: optionId(item.answer),
  };
}

function transformNegative(input, ordinal) {
  const transformed = JSON.parse(JSON.stringify(input));
  const variants = ["instruction_paraphrase", "evidence_reorder", "option_reorder"];
  const variant = variants[ordinal % variants.length];
  if (variant === "evidence_reorder") transformed.evidence.reverse();
  if (variant === "option_reorder") transformed.options.reverse();
  return { input: transformed, variant };
}

function productionTraceRows(repoRoot) {
  const outputRoot = path.join(repoRoot, "benchmarks", "repo-learning", "out");
  const rows = [];
  for (const directory of fs.readdirSync(outputRoot).sort()) {
    const file = path.join(outputRoot, directory, "repo-learning-trace.json");
    if (!fs.existsSync(file)) continue;
    const sanitized = sanitizedTrace(file);
    if (sanitized.containsPrivateDevPath) throw new Error(`production trace contains a private development path: ${path.relative(repoRoot, file)}`);
    const value = sanitized.value;
    if (!value.outcome || typeof value.outcome.required_passed !== "boolean") continue;
    rows.push({
      source_id: directory,
      source_path: path.relative(repoRoot, file),
      source_sha256: sanitized.rawSha256,
      semantic_sha256: sanitized.semanticSha256,
      required_passed: value.outcome.required_passed,
      evidence: {
        goal: String((value.goal_plan && value.goal_plan.goal) || ""),
        goal_type: String((value.goal_plan && value.goal_plan.goal_type) || "unknown"),
        package_manager: value.profile && value.profile.package_manager
          ? String(value.profile.package_manager)
          : "none-recorded",
        validation_results: (value.validation_results || []).map((result) => ({
          command_sha256: sha256(String(result.command || result.name || "unknown")),
          ok: result.ok === true || (result.result && result.result.code === 0 && result.result.timed_out !== true),
          required: result.required !== false,
        })),
        recorded_outcome: {
          executed: value.outcome.executed === true,
          required_passed: value.outcome.required_passed,
        },
      },
    });
  }
  if (rows.length !== 20) throw new Error(`expected exactly 20 production traces, found ${rows.length}`);
  return rows
    .map((row) => ({ ...row, rank: sha256(`${CAMPAIGN}:${PRODUCTION_TYPE}:${row.source_id}`) }))
    .sort((a, b) => a.rank.localeCompare(b.rank));
}

function productionTaskInput(row) {
  const answers = [
    { text: "yes", option_id: optionId("production-required-passed-yes") },
    { text: "no", option_id: optionId("production-required-passed-no") },
    { text: "not recorded", option_id: optionId("production-required-passed-not-recorded") },
    { text: "partially recorded", option_id: optionId("production-required-passed-partial") },
  ].map((option) => ({ ...option, rank: sha256(`${row.source_id}:${option.option_id}`) }))
    .sort((a, b) => a.rank.localeCompare(b.rank))
    .map(({ rank, ...option }) => option);
  return {
    source_id: row.source_id,
    question_type: PRODUCTION_TYPE,
    question: "Did this recorded repository-learning run pass all required validations?",
    evidence: [{
      evidence_id: `trace-${sha256(row.source_id).slice(0, 16)}`,
      turns: [{ role: "user", content: canonicalJson(row.evidence) }],
    }],
    options: answers,
    correct_option_id: row.required_passed
      ? optionId("production-required-passed-yes")
      : optionId("production-required-passed-no"),
  };
}

function compile(sourcePath, repoRoot = path.resolve(__dirname, "..")) {
  const sourceBytes = fs.readFileSync(sourcePath);
  const source = JSON.parse(sourceBytes.toString("utf8"));
  const trials = [];
  for (const type of TYPES) {
    const pool = ranked(source, type);
    if (pool.length < PER_TYPE + 4) throw new Error(`insufficient eligible ${type} tasks`);
    const chosen = pool.slice(0, PER_TYPE);
    for (let index = 0; index < chosen.length; index += 1) {
      const a = taskInput(chosen[index].item, pool);
      const positive = index % 2 === 0;
      let b;
      let variant;
      if (positive) {
        const paired = chosen[(index + 1) % chosen.length].item;
        b = taskInput(paired, pool);
        if (a.correct_option_id === b.correct_option_id) throw new Error("positive pair has identical answer id");
        variant = "real_context_swap";
      } else {
        const transformed = transformNegative(a, index);
        b = transformed.input;
        variant = transformed.variant;
      }
      trials.push({
        decision_id: `${type}-${String(index + 1).padStart(2, "0")}`,
        stratum: type,
        expected_divergent: positive,
        variant,
        input_a: a,
        input_b: b,
      });
    }
  }
  const productionRows = productionTraceRows(repoRoot);
  const oppositeUseCounts = new Map();
  for (let index = 0; index < productionRows.length; index += 1) {
    const row = productionRows[index];
    const a = productionTaskInput(row);
    const positive = index % 2 === 0;
    let b;
    let variant;
    if (positive) {
      const candidates = productionRows.filter((candidate) => candidate.required_passed !== row.required_passed);
      if (!candidates.length) throw new Error("production traces do not contain both pass outcomes");
      const key = String(row.required_passed);
      const useCount = oppositeUseCounts.get(key) || 0;
      const paired = candidates[useCount % candidates.length];
      oppositeUseCounts.set(key, useCount + 1);
      b = productionTaskInput(paired);
      variant = "real_context_swap";
    } else {
      const transformed = transformNegative(a, index);
      b = transformed.input;
      variant = transformed.variant;
    }
    trials.push({
      decision_id: `${PRODUCTION_TYPE}-${String(index + 1).padStart(2, "0")}`,
      stratum: PRODUCTION_TYPE,
      expected_divergent: positive,
      variant,
      input_a: a,
      input_b: b,
    });
  }
  return {
    schema_version: 1,
    campaign: CAMPAIGN,
    sources: {
      benchmark: {
        kind: "checked_in_historical_longmemeval_oracle_answer_sessions_user_turn_projection",
        path: path.relative(repoRoot, path.resolve(sourcePath)),
        sha256: sha256(sourceBytes),
        selection_rule: "first_sha256_ranked_20_eligible_per_type",
      },
      production_traces: {
        kind: "checked_in_completed_repo_learning_traces",
        count: productionRows.length,
        manifest: productionRows.map((row) => ({
          path: row.source_path,
          sha256: row.source_sha256,
          semantic_sha256: row.semantic_sha256,
        })),
        manifest_sha256: sha256(canonicalJson(productionRows.map((row) => ({
          path: row.source_path,
          sha256: row.source_sha256,
          semantic_sha256: row.semantic_sha256,
        })))),
      },
    },
    task_types: [...TYPES, PRODUCTION_TYPE],
    trial_count: trials.length,
    expected_positive_count: trials.filter((trial) => trial.expected_divergent).length,
    expected_negative_count: trials.filter((trial) => !trial.expected_divergent).length,
    trials,
  };
}

function main(argv = process.argv.slice(2)) {
  const source = path.resolve(argv[0] || "recovery/benchmark-48-candidate/data/longmemeval_oracle.json");
  const output = path.resolve(argv[1] || "docs/preregistrations/generated/perc_real_model_validation_v1/curriculum.json");
  const curriculum = compile(source);
  fs.mkdirSync(path.dirname(output), { recursive: true });
  const bytes = Buffer.from(`${canonicalJson(curriculum)}\n`, "utf8");
  fs.writeFileSync(output, bytes, { mode: 0o600 });
  console.log(JSON.stringify({ output, sha256: sha256(bytes), trials: curriculum.trial_count }, null, 2));
}

if (require.main === module) main();

module.exports = {
  CAMPAIGN,
  TYPES,
  PRODUCTION_TYPE,
  compile,
  normalizeAnswer,
  optionId,
  productionTraceRows,
  containsPrivateDevPath,
  sanitizeOperationalTrace,
  sanitizedTrace,
};
