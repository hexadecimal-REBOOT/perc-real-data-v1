#!/usr/bin/env node
"use strict";

const childProcess = require("child_process");
const fs = require("fs");
const path = require("path");

const { sha256 } = require("../perc/PreExecutionCommitmentCapture.js");
const { CAMPAIGN } = require("../perc/ProtocolContract.js");

const ROOT = path.resolve(__dirname, "..");
const OPENSSL = "/usr/bin/openssl";
const OPENSSL_SHA256 = "abe946f05547069237262836b5fee8b5acba00b95acf0ed5b2b2f1578ceb49cf";
const ROOT_CA = path.join(ROOT, "perc/anchor-trust/DigiCertAssuredIDRootCA.crt.pem");
const CHAIN = path.join(ROOT, "perc/anchor-trust/digicert-rfc3161-untrusted-chain.pem");

function resolveBoundPath(value) {
  const resolved = path.isAbsolute(value) ? path.resolve(value) : path.resolve(ROOT, value);
  if (!fs.existsSync(resolved) || !fs.statSync(resolved).isFile()) throw new Error(`anchor artifact is missing: ${value}`);
  return resolved;
}

function hashFile(file) {
  return sha256(fs.readFileSync(file));
}

function verifyAnchor(receiptPath, expected = {}, options = {}) {
  const receiptFile = resolveBoundPath(receiptPath);
  const receipt = JSON.parse(fs.readFileSync(receiptFile, "utf8"));
  if (options.allowFixture && receipt.service === "fixture-external-transparency-service") {
    if (receipt.schema_version !== 1 || receipt.campaign !== CAMPAIGN || receipt.status !== "verified"
        || receipt.subject_kind !== expected.subjectKind || receipt.subject_sha256 !== expected.subjectSha256) {
      throw new Error("fixture anchor contract mismatch");
    }
    const proof = resolveBoundPath(receipt.proof_artifact_path);
    if (hashFile(proof) !== receipt.proof_artifact_sha256) throw new Error("fixture anchor proof mismatch");
    return receipt;
  }
  if (receipt.schema_version !== 1 || receipt.campaign !== CAMPAIGN
      || receipt.receipt_type !== "rfc3161_external_anchor" || receipt.status !== "verified"
      || receipt.service !== "digicert_rfc3161_sha256"
      || receipt.subject_kind !== expected.subjectKind || receipt.subject_sha256 !== expected.subjectSha256
      || receipt.verification_scope !== "chronology_only_bytes_existed_no_later_than_timestamp") {
    throw new Error("RFC3161 anchor contract mismatch");
  }
  const subject = resolveBoundPath(receipt.subject_path);
  const response = resolveBoundPath(receipt.timestamp_response_path);
  if (hashFile(subject) !== receipt.subject_sha256 || hashFile(response) !== receipt.timestamp_response_sha256) {
    throw new Error("RFC3161 anchor artifact hash mismatch");
  }
  if (receipt.openssl_sha256 !== OPENSSL_SHA256 || hashFile(OPENSSL) !== OPENSSL_SHA256
      || hashFile(ROOT_CA) !== receipt.root_ca_sha256
      || hashFile(CHAIN) !== receipt.untrusted_chain_sha256 || hashFile(__filename) !== receipt.verifier_sha256) {
    throw new Error("RFC3161 verifier or trust binding mismatch");
  }
  const result = childProcess.spawnSync(OPENSSL, [
    "ts", "-verify", "-data", subject, "-in", response,
    "-CAfile", ROOT_CA, "-untrusted", CHAIN,
  ], { encoding: "utf8" });
  if (result.status !== 0 || !/Verification: OK/.test(`${result.stdout}\n${result.stderr}`)) {
    throw new Error(`RFC3161 signature verification failed: ${(result.stderr || result.stdout || "").trim()}`);
  }
  return receipt;
}

function main(argv = process.argv.slice(2)) {
  const receiptIndex = argv.indexOf("--receipt");
  const kindIndex = argv.indexOf("--subject-kind");
  const shaIndex = argv.indexOf("--subject-sha256");
  if (receiptIndex === -1 || kindIndex === -1 || shaIndex === -1) {
    throw new Error("usage: --receipt PATH --subject-kind KIND --subject-sha256 SHA256");
  }
  const receipt = verifyAnchor(argv[receiptIndex + 1], { subjectKind: argv[kindIndex + 1], subjectSha256: argv[shaIndex + 1] });
  console.log(JSON.stringify({ status: "verified", receipt }, null, 2));
}

if (require.main === module) {
  try {
    main();
  } catch (error) {
    console.error(error.message);
    process.exit(2);
  }
}

module.exports = { verifyAnchor };
