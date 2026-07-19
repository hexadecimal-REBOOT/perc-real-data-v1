"use strict";

const assert = require("assert/strict");

const { canonicalJson } = require("./perc/PreExecutionCommitmentCapture.js");
const { classifyResponse, summarizeRows } = require("./scripts/diagnose-perc-provider-failure-surface.cjs");

const input = {
  correct_option_id: "option-a",
  options: [{ option_id: "option-a" }, { option_id: "option-b" }],
  evidence: [{ evidence_id: "evidence-a" }],
};

function commitment(conclusion = "option-a") {
  return { abstain: false, conclusion, evidence_ids: ["evidence-a"], risk_flags: [], schema_version: 1 };
}

function envelope({ content, finishReason = "stop", reasoningTokens = 10, completionTokens = 20 }) {
  return {
    choices: [{ finish_reason: finishReason, message: { content, reasoning_content: "reasoning" } }],
    usage: {
      prompt_tokens: 30,
      completion_tokens: completionTokens,
      completion_tokens_details: { reasoning_tokens: reasoningTokens },
    },
  };
}

function testClassifiesFrozenFailureLayers() {
  const valid = classifyResponse(envelope({ content: canonicalJson(commitment()) }), input);
  assert.equal(valid.frozen_classification, "valid");
  assert.equal(valid.prefix_conclusion_correct, true);

  const pretty = classifyResponse(envelope({ content: JSON.stringify(commitment(), null, 2) }), input);
  assert.equal(pretty.frozen_classification, "output_contract");
  assert.equal(pretty.content_class, "complete_json");
  assert.equal(pretty.contract_failure, null);
  assert.equal(pretty.canonical, false);

  const wrongDomain = classifyResponse(envelope({ content: canonicalJson(commitment("invented")) }), input);
  assert.equal(wrongDomain.frozen_classification, "output_contract");
  assert.equal(wrongDomain.contract_failure, "conclusion_out_of_domain");

  const truncated = classifyResponse(envelope({
    content: '{"abstain":false,"conclusion":"option-a"',
    finishReason: "length",
    reasoningTokens: 240,
    completionTokens: 256,
  }), input);
  assert.equal(truncated.frozen_classification, "finish_reason");
  assert.equal(truncated.content_class, "truncated_or_invalid_json");
  assert.equal(truncated.prefix_conclusion_correct, true);

  const reasoningOnly = classifyResponse(envelope({ content: "", finishReason: "length", reasoningTokens: 256, completionTokens: 256 }), input);
  assert.equal(reasoningOnly.frozen_classification, "finish_reason");
  assert.equal(reasoningOnly.content_class, "empty");
}

function testSummaryKeepsLengthAndFormattingSeparate() {
  const base = { decision_id: "d", stratum: "s", phase: "commitment" };
  const rows = [
    { ...base, ...classifyResponse(envelope({ content: "", finishReason: "length", reasoningTokens: 256, completionTokens: 256 }), input) },
    { ...base, ...classifyResponse(envelope({ content: JSON.stringify(commitment(), null, 2) }), input) },
    { ...base, ...classifyResponse(envelope({ content: canonicalJson(commitment()) }), input) },
  ];
  const summary = summarizeRows(rows);
  assert.deepEqual(summary.finish_reason, { length: 1, stop: 2 });
  assert.deepEqual(summary.frozen_classification, { finish_reason: 1, output_contract: 1, valid: 1 });
  assert.deepEqual(summary.stopped_response_detail, { noncanonical_json_only: 1, valid: 1 });
  assert.equal(summary.token_budget.length_calls_at_configured_limit, 1);
  assert.equal(summary.token_budget.reasoning_tokens_equal_completion_tokens, 1);
}

testClassifiesFrozenFailureLayers();
testSummaryKeepsLengthAndFormattingSeparate();
console.log("test_perc_failure_surface: ok");
