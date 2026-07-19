#!/usr/bin/env node
"use strict";

const childProcess = require("child_process");
const fs = require("fs");
const path = require("path");

const { canonicalJson, sha256 } = require("../perc/PreExecutionCommitmentCapture.js");
const { CAMPAIGN } = require("../perc/ProtocolContract.js");
const { verifyAnchor } = require("./verify-perc-rfc3161-anchor.cjs");

const ROOT = path.resolve(__dirname, "..");
const OPENSSL = "/usr/bin/openssl";
const CURL = "/usr/bin/curl";
const ROOT_CA = path.join(ROOT, "perc/anchor-trust/DigiCertAssuredIDRootCA.crt.pem");
const CHAIN = path.join(ROOT, "perc/anchor-trust/digicert-rfc3161-untrusted-chain.pem");
const TSA_URL = "http://timestamp.digicert.com";

function hashFile(file) {
  return sha256(fs.readFileSync(file));
}

function run(command, args, label) {
  const result = childProcess.spawnSync(command, args, { encoding: "utf8" });
  if (result.status !== 0) throw new Error(`${label} failed: ${(result.stderr || result.stdout || "").trim()}`);
}

function createAnchor({ subjectPath, subjectKind, outputPath, evidenceDirectory }) {
  const subject = path.resolve(subjectPath);
  const output = path.resolve(outputPath);
  const evidence = path.resolve(evidenceDirectory);
  if (!fs.existsSync(subject) || !fs.statSync(subject).isFile()) throw new Error("subject artifact is missing");
  if (fs.existsSync(output) || fs.existsSync(evidence)) throw new Error("anchor output or evidence directory already exists");
  fs.mkdirSync(evidence, { recursive: false });
  const query = path.join(evidence, "timestamp-query.tsq");
  const response = path.join(evidence, "timestamp-response.tsr");
  run(OPENSSL, ["ts", "-query", "-data", subject, "-sha256", "-cert", "-out", query], "timestamp query generation");
  run(CURL, ["--fail", "--silent", "--show-error", "--header", "Content-Type: application/timestamp-query", "--data-binary", `@${query}`, "--output", response, TSA_URL], "timestamp request");
  const relative = (file) => path.relative(ROOT, file);
  const receipt = {
    schema_version: 1,
    campaign: CAMPAIGN,
    receipt_type: "rfc3161_external_anchor",
    status: "verified",
    service: "digicert_rfc3161_sha256",
    subject_kind: subjectKind,
    subject_path: relative(subject),
    subject_sha256: hashFile(subject),
    timestamp_response_path: relative(response),
    timestamp_response_sha256: hashFile(response),
    openssl_sha256: hashFile(OPENSSL),
    root_ca_sha256: hashFile(ROOT_CA),
    untrusted_chain_sha256: hashFile(CHAIN),
    verifier_sha256: hashFile(path.join(ROOT, "scripts/verify-perc-rfc3161-anchor.cjs")),
    verification_scope: "chronology_only_bytes_existed_no_later_than_timestamp",
    scope_exclusions: {
      timestamp_authenticates_content: false,
      timestamp_authenticates_authorship: false,
      timestamp_proves_claim_truth: false,
    },
  };
  fs.mkdirSync(path.dirname(output), { recursive: true });
  fs.writeFileSync(output, `${canonicalJson(receipt)}\n`, { mode: 0o600, flag: "wx" });
  verifyAnchor(output, { subjectKind, subjectSha256: receipt.subject_sha256 });
  return receipt;
}

function main(argv = process.argv.slice(2)) {
  const value = (flag) => {
    const index = argv.indexOf(flag);
    if (index === -1 || !argv[index + 1]) throw new Error(`missing ${flag}`);
    return argv[index + 1];
  };
  const result = createAnchor({
    subjectPath: value("--subject"),
    subjectKind: value("--subject-kind"),
    outputPath: value("--output"),
    evidenceDirectory: value("--evidence-dir"),
  });
  console.log(JSON.stringify(result, null, 2));
}

if (require.main === module) {
  try {
    main();
  } catch (error) {
    console.error(error.message);
    process.exit(2);
  }
}

module.exports = { createAnchor };
