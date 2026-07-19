#!/usr/bin/env node
"use strict";

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const { canonicalJson, sha256 } = require("../perc/PreExecutionCommitmentCapture.js");

const CAMPAIGN = "perc_real_model_validation_v1_independent_replication";
const INDEPENDENCE_DECLARATION = "I independently operated this replication, do not share control of the original principal's accounts or infrastructure, and am publicly accountable for this report.";

function readJson(file) {
  return JSON.parse(fs.readFileSync(file, "utf8"));
}

function createReport({ configFile, evaluationFile, evidenceManifestFile, outputFile, repository, runId, privateKeyBase64 }) {
  const config = readJson(configFile);
  const evaluationBytes = fs.readFileSync(evaluationFile);
  const evaluation = JSON.parse(evaluationBytes);
  const evidenceManifestBytes = fs.readFileSync(evidenceManifestFile);
  if (config.campaign !== CAMPAIGN || config.status !== "sealed_public_replication") throw new Error("provider config is not sealed");
  if (evaluation.campaign !== CAMPAIGN) throw new Error("evaluation campaign mismatch");
  if (!/^[a-f0-9]{40}$/.test(config.source_revision || "")) throw new Error("source revision is not bound");
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repository || "")) throw new Error("GitHub repository is invalid");
  if (!/^[0-9]+$/.test(String(runId || ""))) throw new Error("GitHub run ID is invalid");
  const owner = repository.split("/")[0];
  const independent = owner.toLowerCase() !== String(config.original_principal_github_owner).toLowerCase();
  let privateKey;
  try {
    privateKey = crypto.createPrivateKey(Buffer.from(privateKeyBase64, "base64").toString("utf8"));
  } catch (error) {
    throw new Error("report signing key is missing or invalid");
  }
  if (privateKey.asymmetricKeyType !== "ed25519") throw new Error("report signing key must be Ed25519");
  const publicKeyPem = crypto.createPublicKey(privateKey).export({ type: "spki", format: "pem" });
  const signedPayload = {
    schema_version: 1,
    report_type: "perc_independent_replication_report",
    campaign: CAMPAIGN,
    report_class: independent ? "independent_platform_attested" : "platform_attested_self_run",
    github_owner: owner,
    github_repository: repository,
    github_run_id: String(runId),
    public_identity_url: `https://github.com/${owner}`,
    original_principal_github_owner: config.original_principal_github_owner,
    distinct_from_original_principal: independent,
    independence_declaration: independent ? INDEPENDENCE_DECLARATION : null,
    source_revision: config.source_revision,
    evidence_manifest_sha256: sha256(evidenceManifestBytes),
    evaluation_sha256: sha256(evaluationBytes),
    evaluation_verdict: evaluation.verdict,
    metrics_passed: evaluation.verdict === "independent_replication_metrics_passed",
    claim_scope: "explicit_structured_pre_execution_commitment_on_frozen_real_data_controls",
    identity_scope: "github_principal_platform_attested_report_key_bound_civil_identity_not_proven",
  };
  const signature = crypto.sign(null, Buffer.from(canonicalJson(signedPayload), "utf8"), privateKey);
  const report = {
    signed_payload: signedPayload,
    signature: {
      algorithm: "ed25519",
      public_key_pem: publicKeyPem,
      public_key_sha256: sha256(publicKeyPem),
      signature_base64: signature.toString("base64"),
    },
  };
  fs.writeFileSync(outputFile, `${canonicalJson(report)}\n`, { mode: 0o600, flag: "wx" });
  return report;
}

function main(argv = process.argv.slice(2)) {
  const value = (flag) => {
    const index = argv.indexOf(flag);
    if (index === -1 || !argv[index + 1]) throw new Error(`missing ${flag}`);
    return argv[index + 1];
  };
  const envName = value("--private-key-env");
  const report = createReport({
    configFile: path.resolve(value("--config")),
    evaluationFile: path.resolve(value("--evaluation")),
    evidenceManifestFile: path.resolve(value("--evidence-manifest")),
    outputFile: path.resolve(value("--output")),
    repository: value("--github-repository"),
    runId: value("--github-run-id"),
    privateKeyBase64: process.env[envName],
  });
  console.log(JSON.stringify({ report_class: report.signed_payload.report_class, public_key_sha256: report.signature.public_key_sha256 }, null, 2));
}

if (require.main === module) {
  try { main(); } catch (error) { console.error(error.message); process.exit(2); }
}

module.exports = { CAMPAIGN, INDEPENDENCE_DECLARATION, createReport };
