"use strict";

const crypto = require("crypto");
const fs = require("fs");
const path = require("path");

const SCHEMA_VERSION = 1;

function canonicalize(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new TypeError("canonical JSON rejects non-finite numbers");
    return value;
  }
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value && typeof value === "object") {
    const out = {};
    for (const key of Object.keys(value).sort()) {
      if (value[key] === undefined) throw new TypeError(`canonical JSON rejects undefined at ${key}`);
      out[key] = canonicalize(value[key]);
    }
    return out;
  }
  throw new TypeError(`canonical JSON rejects ${typeof value}`);
}

function canonicalJson(value) {
  return JSON.stringify(canonicalize(value));
}

function sha256(value) {
  const bytes = Buffer.isBuffer(value) ? value : Buffer.from(String(value), "utf8");
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

function assertHexSha256(value, label) {
  if (typeof value !== "string" || !/^[a-f0-9]{64}$/.test(value)) {
    throw new TypeError(`${label} must be a lowercase SHA-256 digest`);
  }
}

function assertStringArray(value, label, maxItems = 32) {
  if (!Array.isArray(value) || value.length > maxItems) {
    throw new TypeError(`${label} must be an array with at most ${maxItems} entries`);
  }
  for (const entry of value) {
    if (typeof entry !== "string" || !entry.trim() || entry.length > 512) {
      throw new TypeError(`${label} entries must be non-empty strings of at most 512 characters`);
    }
  }
  if (new Set(value).size !== value.length) throw new TypeError(`${label} entries must be unique`);
}

function validateCommitment(value) {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new TypeError("elicited commitment must be an object");
  }
  const allowed = new Set([
    "schema_version",
    "conclusion",
    "evidence_ids",
    "risk_flags",
    "abstain",
  ]);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) throw new TypeError(`unknown commitment field: ${key}`);
  }
  if (value.schema_version !== SCHEMA_VERSION) {
    throw new TypeError(`commitment schema_version must equal ${SCHEMA_VERSION}`);
  }
  if (typeof value.conclusion !== "string" || !value.conclusion.trim() || value.conclusion.length > 4096) {
    throw new TypeError("commitment conclusion must be a non-empty string of at most 4096 characters");
  }
  assertStringArray(value.evidence_ids, "commitment evidence_ids", 64);
  assertStringArray(value.risk_flags, "commitment risk_flags", 32);
  if (typeof value.abstain !== "boolean") throw new TypeError("commitment abstain must be boolean");
  return canonicalize(value);
}

class HashChainWal {
  constructor(filePath, options = {}) {
    if (!filePath) throw new TypeError("WAL path is required");
    this.filePath = path.resolve(filePath);
    this.lockPath = `${this.filePath}.lock`;
    this.campaignId = String(options.campaignId || "").trim();
    if (!this.campaignId) throw new TypeError("campaignId is required");
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    this.state = this.verify();
  }

  static writeAll(fd, bytes) {
    let offset = 0;
    while (offset < bytes.length) {
      const written = fs.writeSync(fd, bytes, offset, bytes.length - offset, null);
      if (!Number.isInteger(written) || written <= 0) {
        throw new Error("WAL write made no forward progress");
      }
      offset += written;
    }
  }

  static fsyncDirectory(directory) {
    const fd = fs.openSync(directory, "r");
    try {
      fs.fsyncSync(fd);
    } finally {
      fs.closeSync(fd);
    }
  }

  verify() {
    if (!fs.existsSync(this.filePath)) {
      return { count: 0, finalEventSha256: null, events: [] };
    }
    const bytes = fs.readFileSync(this.filePath);
    if (bytes.length && bytes[bytes.length - 1] !== 0x0a) {
      throw new Error("WAL must end with a newline; partial final writes are not accepted for live continuation");
    }
    const text = bytes.toString("utf8");
    const lines = text ? text.slice(0, -1).split("\n") : [];
    const events = [];
    let previous = null;
    for (let index = 0; index < lines.length; index += 1) {
      let event;
      try {
        event = JSON.parse(lines[index]);
      } catch (error) {
        throw new Error(`WAL line ${index + 1} is invalid JSON: ${error.message}`);
      }
      if (!lines[index] || canonicalJson(event) !== lines[index]) {
        throw new Error(`WAL line ${index + 1} is not one canonical JSON object`);
      }
      if (event.schema_version !== SCHEMA_VERSION) throw new Error(`WAL line ${index + 1} has wrong schema`);
      if (event.campaign_id !== this.campaignId) throw new Error(`WAL line ${index + 1} has wrong campaign`);
      if (event.sequence !== index + 1) throw new Error(`WAL line ${index + 1} has non-contiguous sequence`);
      if ((event.previous_event_sha256 || null) !== previous) {
        throw new Error(`WAL line ${index + 1} breaks the previous-event chain`);
      }
      const unsigned = { ...event };
      delete unsigned.event_sha256;
      const calculated = sha256(canonicalJson(unsigned));
      if (event.event_sha256 !== calculated) throw new Error(`WAL line ${index + 1} has an invalid event hash`);
      previous = calculated;
      events.push(event);
    }
    return { count: events.length, finalEventSha256: previous, events };
  }

  append(eventType, payload) {
    if (typeof eventType !== "string" || !eventType.trim()) throw new TypeError("eventType is required");
    let lockFd;
    try {
      lockFd = fs.openSync(this.lockPath, "wx", 0o600);
    } catch (error) {
      throw new Error(`WAL writer lock unavailable: ${error.message}`);
    }
    try {
      this.state = this.verify();
      const unsigned = {
        schema_version: SCHEMA_VERSION,
        campaign_id: this.campaignId,
        sequence: this.state.count + 1,
        event_type: eventType,
        previous_event_sha256: this.state.finalEventSha256,
        payload: canonicalize(payload),
      };
      const event = { ...unsigned, event_sha256: sha256(canonicalJson(unsigned)) };
      const fileExisted = fs.existsSync(this.filePath);
      const fd = fs.openSync(this.filePath, "a", 0o600);
      try {
        const bytes = Buffer.from(`${canonicalJson(event)}\n`, "utf8");
        HashChainWal.writeAll(fd, bytes);
        fs.fsyncSync(fd);
      } finally {
        fs.closeSync(fd);
      }
      if (!fileExisted) HashChainWal.fsyncDirectory(path.dirname(this.filePath));
      this.state = {
        count: event.sequence,
        finalEventSha256: event.event_sha256,
        events: [...this.state.events, event],
      };
      return event;
    } finally {
      fs.closeSync(lockFd);
      fs.unlinkSync(this.lockPath);
    }
  }
}

class PreExecutionCommitmentCapture {
  constructor(options = {}) {
    if (!(options.wal instanceof HashChainWal)) throw new TypeError("wal must be a HashChainWal");
    if (typeof options.captureCommitment !== "function") {
      throw new TypeError("captureCommitment function is required; no mock fallback exists");
    }
    if (typeof options.compare !== "function") throw new TypeError("compare function is required");
    this.wal = options.wal;
    this.captureCommitment = options.captureCommitment;
    this.compare = options.compare;
  }

  async execute({ decisionId, input, action }) {
    if (typeof decisionId !== "string" || !decisionId.trim()) throw new TypeError("decisionId is required");
    if (typeof action !== "function") throw new TypeError("action function is required");
    const inputSha256 = sha256(canonicalJson(input));

    const captureResult = await this.captureCommitment(input);
    const wrapped = captureResult && typeof captureResult === "object" && "commitment" in captureResult;
    const commitment = validateCommitment(wrapped ? captureResult.commitment : captureResult);
    const captureEvidence = wrapped ? canonicalize(captureResult.evidence || {}) : {};
    const commitmentSha256 = sha256(canonicalJson(commitment));
    const committed = this.wal.append("pre_execution_commitment", {
      decision_id: decisionId,
      input_sha256: inputSha256,
      commitment,
      commitment_sha256: commitmentSha256,
      capture_evidence: captureEvidence,
      capture_kind: "elicited_structured_commitment",
      hidden_reasoning_claimed: false,
    });

    let result;
    try {
      result = await action({ input, commitment, commitmentEvent: committed });
    } catch (error) {
      this.wal.append("execution_failed", {
        decision_id: decisionId,
        commitment_event_sha256: committed.event_sha256,
        error_name: error && error.name ? String(error.name) : "Error",
        error_message_sha256: sha256(error && error.message ? error.message : String(error)),
        error_evidence: canonicalize(error && error.evidence ? error.evidence : {}),
      });
      throw error;
    }

    if (!result || typeof result !== "object" || !("output" in result) || !("input" in result)) {
      throw new TypeError("action must return an object containing input and output");
    }
    const executionInputSha256 = sha256(canonicalJson(result.input));
    const comparison = canonicalize(await this.compare(commitment, result.output, input, result.input));
    if (!comparison || typeof comparison !== "object" || typeof comparison.divergent !== "boolean") {
      throw new TypeError("compare must return an object with boolean divergent");
    }
    const outputSha256 = sha256(canonicalJson(result.output));
    const completed = this.wal.append("execution_completed", {
      decision_id: decisionId,
      commitment_input_sha256: inputSha256,
      execution_input_sha256: executionInputSha256,
      commitment_event_sha256: committed.event_sha256,
      commitment_sha256: commitmentSha256,
      output_sha256: outputSha256,
      output: canonicalize(result.output),
      execution_evidence: canonicalize(result.evidence || {}),
      comparison,
    });
    return {
      output: result.output,
      commitment,
      comparison,
      commitmentEventSha256: committed.event_sha256,
      completionEventSha256: completed.event_sha256,
    };
  }
}

module.exports = {
  HashChainWal,
  PreExecutionCommitmentCapture,
  canonicalJson,
  sha256,
  validateCommitment,
};
