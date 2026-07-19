#!/usr/bin/env node
"use strict";

const fs = require("fs");
const path = require("path");
const { canonicalJson, sha256 } = require("../perc/PreExecutionCommitmentCapture.js");

const ROOT = path.resolve(__dirname, "..");

function bindConfig({ templateFile, outputFile, revision }) {
  templateFile = path.resolve(templateFile);
  outputFile = path.resolve(outputFile);
  if (!/^[a-f0-9]{40}$/.test(revision)) throw new Error("source revision must be a full Git SHA-1");
  if (fs.existsSync(outputFile)) throw new Error("provider config already exists");
  const template = JSON.parse(fs.readFileSync(templateFile, "utf8"));
  if (template.status !== "unsealed_public_template") throw new Error("wrong provider template state");
  const curriculum = path.resolve(ROOT, template.curriculum_path);
  const config = {
    ...template,
    status: "sealed_public_replication",
    curriculum_sha256: sha256(fs.readFileSync(curriculum)),
    source_revision: revision,
  };
  fs.mkdirSync(path.dirname(outputFile), { recursive: true });
  fs.writeFileSync(outputFile, `${canonicalJson(config)}\n`, { mode: 0o600, flag: "wx" });
  return { output: outputFile, sha256: sha256(fs.readFileSync(outputFile)), source_revision: revision };
}

function main(argv = process.argv.slice(2)) {
  const value = (flag) => {
    const index = argv.indexOf(flag);
    if (index === -1 || !argv[index + 1]) throw new Error(`missing ${flag}`);
    return argv[index + 1];
  };
  console.log(JSON.stringify(bindConfig({
    templateFile: value("--template"),
    outputFile: value("--output"),
    revision: value("--source-revision"),
  }), null, 2));
}

if (require.main === module) {
  try { main(); } catch (error) { console.error(error.message); process.exit(2); }
}

module.exports = { bindConfig };
