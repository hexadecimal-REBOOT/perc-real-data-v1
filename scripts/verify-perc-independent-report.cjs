#!/usr/bin/env node
"use strict";

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const { spawnSync } = require("child_process");

const { canonicalJson, sha256 } = require("../perc/PreExecutionCommitmentCapture.js");
const { collect } = require("./create-perc-evidence-manifest.cjs");
const { evaluate } = require("./evaluate-perc-provider-replication.cjs");
const { CAMPAIGN, INDEPENDENCE_DECLARATION } = require("./create-perc-independent-report.cjs");
const { verifyAnchor } = require("./verify-perc-rfc3161-anchor.cjs");

const CONFIG_PATH = "docs/reproduction/perc-real-data-v1/provider-config.json";
const EVALUATION_PATH = "docs/reproduction/perc-real-data-v1/output/evaluation.json";
const ORIGINAL_PRINCIPAL_GITHUB_OWNER = "hexadecimal-REBOOT";

function verifySignedReport(report) {
  if (!report || typeof report !== "object" || Array.isArray(report)) throw new Error("report must be an object");
  if (canonicalJson(Object.keys(report).sort()) !== canonicalJson(["signature", "signed_payload"])) throw new Error("report keys differ from contract");
  const payload = report.signed_payload;
  const signature = report.signature;
  if (!payload || !signature || signature.algorithm !== "ed25519") throw new Error("report signature contract mismatch");
  if (sha256(signature.public_key_pem) !== signature.public_key_sha256) throw new Error("report public key hash mismatch");
  const publicKey = crypto.createPublicKey(signature.public_key_pem);
  if (publicKey.asymmetricKeyType !== "ed25519") throw new Error("report public key is not Ed25519");
  if (!crypto.verify(null, Buffer.from(canonicalJson(payload), "utf8"), publicKey, Buffer.from(signature.signature_base64, "base64"))) throw new Error("report signature verification failed");
  if (payload.schema_version !== 1 || payload.report_type !== "perc_independent_replication_report" || payload.campaign !== CAMPAIGN) throw new Error("report identity mismatch");
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(payload.github_repository || "")) throw new Error("report repository is invalid");
  const owner = payload.github_repository.split("/")[0];
  if (payload.github_owner !== owner || payload.public_identity_url !== `https://github.com/${owner}`) throw new Error("report public identity mismatch");
  if (payload.original_principal_github_owner !== ORIGINAL_PRINCIPAL_GITHUB_OWNER) throw new Error("report original principal mismatch");
  const distinct = owner.toLowerCase() !== ORIGINAL_PRINCIPAL_GITHUB_OWNER.toLowerCase();
  if (payload.distinct_from_original_principal !== distinct) throw new Error("report independence classification mismatch");
  if (distinct && (payload.report_class !== "independent_platform_attested" || payload.independence_declaration !== INDEPENDENCE_DECLARATION)) throw new Error("independent report declaration mismatch");
  if (!distinct && (payload.report_class !== "platform_attested_self_run" || payload.independence_declaration !== null)) throw new Error("self-run report classification mismatch");
  return payload;
}

function validatePolicy(policy, ghExecutable) {
  if (policy.schema_version !== 1 || policy.campaign !== CAMPAIGN || policy.status !== "sealed_public_verification_policy") throw new Error("verification policy is not sealed");
  if (!/^[a-f0-9]{40}$/.test(policy.reviewed_source_revision || "")) throw new Error("policy lacks reviewed source revision");
  if (policy.curriculum_sha256 !== "226ab99a7fff379ddc7a9f4d6ffb89f23a736629408d63ea2d5a926a51ee4c3b"
      || policy.original_principal_github_owner !== ORIGINAL_PRINCIPAL_GITHUB_OWNER
      || policy.workflow_path !== ".github/workflows/perc-independent-replication.yml") throw new Error("verification policy contract mismatch");
  if (!policy.gh_attestation_verifier || sha256(fs.readFileSync(ghExecutable)) !== policy.gh_attestation_verifier.executable_sha256) throw new Error("GitHub attestation verifier hash mismatch");
  if (!policy.external_anchor || typeof policy.external_anchor.receipt_path !== "string" || !policy.external_anchor.receipt_path) throw new Error("verification policy external anchor is not bound");
  return policy;
}

function run(executable, args, label) {
  const result = spawnSync(executable, args, { encoding: "utf8" });
  if (result.error || result.status !== 0) throw new Error(`${label} failed: ${(result.error && result.error.message) || result.stderr || result.stdout}`.trim());
  return result.stdout;
}

function verifyAttestation(ghExecutable, subject, bundle, payload, revision, label) {
  const workflow = `github.com/${payload.github_repository}/.github/workflows/perc-independent-replication.yml`;
  const stdout = run(ghExecutable, ["attestation", "verify", subject, "--repo", payload.github_repository, "--bundle", bundle,
    "--source-digest", revision, "--signer-workflow", workflow, "--deny-self-hosted-runners", "--format", "json"], `${label} attestation verification`);
  const values = JSON.parse(stdout);
  if (!Array.isArray(values) || values.length < 1) throw new Error(`${label} has no verified attestation`);
  return { count: values.length, verification_sha256: sha256(canonicalJson(values)) };
}

function verifyManifest(root, manifest) {
  if (manifest.schema_version !== 1 || manifest.campaign !== CAMPAIGN || manifest.manifest_type !== "perc_evidence_file_manifest") throw new Error("evidence manifest contract mismatch");
  const observed = collect(root);
  if (canonicalJson(observed) !== canonicalJson(manifest.files)) throw new Error("evidence directory differs from attested manifest");
}

function verifyPackage({ evidenceDirectory, manifestFile, reportFile, manifestBundle, reportBundle, policyFile, ghExecutable, allowFixture = false }) {
  const policyBytes = fs.readFileSync(policyFile);
  const policy = validatePolicy(JSON.parse(policyBytes), ghExecutable);
  verifyAnchor(policy.external_anchor.receipt_path, { subjectKind: "provider_verification_policy", subjectSha256: sha256(policyBytes) }, { allowFixture });
  const reportBytes = fs.readFileSync(reportFile);
  const report = JSON.parse(reportBytes);
  const payload = verifySignedReport(report);
  const revision = policy.reviewed_source_revision;
  if (payload.source_revision !== revision) throw new Error("report source revision differs from reviewed policy");
  const reportAttestation = verifyAttestation(ghExecutable, reportFile, reportBundle, payload, revision, "report");
  const manifestAttestation = verifyAttestation(ghExecutable, manifestFile, manifestBundle, payload, revision, "manifest");
  const manifestBytes = fs.readFileSync(manifestFile);
  if (payload.evidence_manifest_sha256 !== sha256(manifestBytes)) throw new Error("evidence manifest hash mismatch");
  const manifest = JSON.parse(manifestBytes);
  if (manifest.source_revision !== revision) throw new Error("manifest source revision mismatch");
  verifyManifest(evidenceDirectory, manifest);
  const configFile = path.join(evidenceDirectory, CONFIG_PATH);
  const evaluationFile = path.join(evidenceDirectory, EVALUATION_PATH);
  const config = JSON.parse(fs.readFileSync(configFile, "utf8"));
  if (config.curriculum_sha256 !== policy.curriculum_sha256 || config.source_revision !== revision) throw new Error("evidence config differs from reviewed policy");
  const evaluationBytes = fs.readFileSync(evaluationFile);
  if (payload.evaluation_sha256 !== sha256(evaluationBytes)) throw new Error("evaluation hash mismatch");
  const recomputed = evaluate(configFile, { root: evidenceDirectory });
  const recorded = JSON.parse(evaluationBytes);
  if (canonicalJson(recomputed) !== canonicalJson(recorded)) throw new Error("published evaluation does not reproduce from evidence files");
  if (recorded.verdict !== payload.evaluation_verdict || payload.metrics_passed !== (recorded.verdict === "independent_replication_metrics_passed")) throw new Error("report evaluation summary mismatch");
  if (!recorded.platform_context || recorded.platform_context.github_repository !== payload.github_repository
      || recorded.platform_context.github_run_id !== payload.github_run_id || recorded.platform_context.github_sha !== revision) throw new Error("report and WAL platform identity mismatch");
  return {
    schema_version: 1,
    campaign: CAMPAIGN,
    verdict: "perc_replication_dossier_mechanical_checks_passed",
    feature_claim_issued: false,
    feature_claim_gate: "requires_external_authenticated_independence_adjudication",
    metrics_passed: recorded.verdict === "independent_replication_metrics_passed",
    reported_class: payload.report_class,
    social_independence_scope: "declared_and_account_distinct_not_common_control_proven",
    reviewed_source_revision: revision,
    github_repository: payload.github_repository,
    manifest_sha256: sha256(manifestBytes),
    report_sha256: sha256(reportBytes),
    evaluation_sha256: payload.evaluation_sha256,
    manifest_attestation: manifestAttestation,
    report_attestation: reportAttestation,
  };
}

function main(argv = process.argv.slice(2)) {
  const value = (flag) => { const index = argv.indexOf(flag); if (index === -1 || !argv[index + 1]) throw new Error(`missing ${flag}`); return argv[index + 1]; };
  const result = verifyPackage({
    evidenceDirectory: path.resolve(value("--evidence-directory")), manifestFile: path.resolve(value("--manifest")), reportFile: path.resolve(value("--report")),
    manifestBundle: path.resolve(value("--manifest-attestation")), reportBundle: path.resolve(value("--report-attestation")),
    policyFile: path.resolve(value("--policy")), ghExecutable: path.resolve(value("--gh-executable")),
  });
  console.log(JSON.stringify(result, null, 2));
}

if (require.main === module) { try { main(); } catch (error) { console.error(error.message); process.exit(2); } }

module.exports = { validatePolicy, verifyManifest, verifyPackage, verifySignedReport };
