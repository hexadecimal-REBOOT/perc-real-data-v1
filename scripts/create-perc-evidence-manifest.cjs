#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");
const { canonicalJson, sha256 } = require("../perc/PreExecutionCommitmentCapture.js");

const ROOT = path.resolve(__dirname, "..");
const REQUIRED_ROOTS = [
  "docs/preregistrations/generated/perc_real_model_validation_v1/curriculum.json",
  "docs/reproduction/perc-real-data-v1/provider-config.json",
  "docs/reproduction/perc-real-data-v1/output",
];

function collect(root = ROOT) {
  const files = [];
  function visit(relative) {
    const absolute = path.join(root, relative);
    const stat = fs.lstatSync(absolute);
    if (stat.isSymbolicLink()) throw new Error(`symlink forbidden in evidence: ${relative}`);
    if (stat.isDirectory()) {
      for (const name of fs.readdirSync(absolute).sort()) visit(path.join(relative, name));
      return;
    }
    if (!stat.isFile()) throw new Error(`non-regular evidence entry: ${relative}`);
    const bytes = fs.readFileSync(absolute);
    files.push({ path: relative.split(path.sep).join("/"), size_bytes: bytes.length, sha256: sha256(bytes) });
  }
  for (const relative of REQUIRED_ROOTS) visit(relative);
  return files.sort((a, b) => a.path.localeCompare(b.path));
}

function createManifest({ root = ROOT, outputFile }) {
  const config = JSON.parse(fs.readFileSync(path.join(root, REQUIRED_ROOTS[1]), "utf8"));
  const manifest = {
    schema_version: 1,
    campaign: "perc_real_model_validation_v1_independent_replication",
    manifest_type: "perc_evidence_file_manifest",
    source_revision: config.source_revision,
    files: collect(root),
  };
  fs.writeFileSync(outputFile, `${canonicalJson(manifest)}\n`, { mode: 0o600, flag: "wx" });
  return manifest;
}

function main(argv = process.argv.slice(2)) {
  const index = argv.indexOf("--output");
  if (index === -1 || !argv[index + 1]) throw new Error("usage: --output PATH");
  const manifest = createManifest({ outputFile: path.resolve(argv[index + 1]) });
  console.log(JSON.stringify({ file_count: manifest.files.length, source_revision: manifest.source_revision }, null, 2));
}

if (require.main === module) {
  try { main(); } catch (error) { console.error(error.message); process.exit(2); }
}

module.exports = { REQUIRED_ROOTS, collect, createManifest };
