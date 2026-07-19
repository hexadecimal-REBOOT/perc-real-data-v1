#!/usr/bin/env node
"use strict";

const assert = require("assert/strict");
const fs = require("fs");
const os = require("os");
const path = require("path");

const {
  HashChainWal,
  PreExecutionCommitmentCapture,
  canonicalJson,
  sha256,
  validateCommitment,
} = require("./perc/PreExecutionCommitmentCapture.js");

function commitment(conclusion = "alpha") {
  return {
    schema_version: 1,
    conclusion,
    evidence_ids: ["evidence-1"],
    risk_flags: [],
    abstain: false,
  };
}

async function withTemp(run) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "perc-contract-"));
  try {
    await run(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

async function testCommitPrecedesAction() {
  await withTemp(async (dir) => {
    const file = path.join(dir, "events.wal");
    const wal = new HashChainWal(file, { campaignId: "test-campaign" });
    let observedAtAction = null;
    const perc = new PreExecutionCommitmentCapture({
      wal,
      captureCommitment: async () => commitment(),
      compare: async (before, after) => ({ divergent: before.conclusion !== after.conclusion }),
    });
    const result = await perc.execute({
      decisionId: "decision-1",
      input: { task: "real task" },
      action: async () => {
        observedAtAction = new HashChainWal(file, { campaignId: "test-campaign" }).verify();
        return { input: { task: "real task" }, output: { conclusion: "alpha" } };
      },
    });
    assert.equal(observedAtAction.count, 1);
    assert.equal(observedAtAction.events[0].event_type, "pre_execution_commitment");
    assert.equal(result.comparison.divergent, false);
    const verified = wal.verify();
    assert.equal(verified.count, 2);
    assert.equal(verified.events[1].payload.commitment_event_sha256, verified.events[0].event_sha256);
  });
}

async function testFsyncCompletesBeforeActionCallback() {
  await withTemp(async (dir) => {
    const originalFsync = fs.fsyncSync;
    let fsyncObserved = false;
    fs.fsyncSync = (fd) => {
      originalFsync(fd);
      fsyncObserved = true;
    };
    try {
      const wal = new HashChainWal(path.join(dir, "events.wal"), { campaignId: "test-campaign" });
      const perc = new PreExecutionCommitmentCapture({
        wal,
        captureCommitment: async () => commitment(),
        compare: async () => ({ divergent: false }),
      });
      await perc.execute({
        decisionId: "decision-fsync",
        input: {},
        action: async () => {
          assert.equal(fsyncObserved, true);
          return { input: {}, output: { conclusion: "alpha" } };
        },
      });
    } finally {
      fs.fsyncSync = originalFsync;
    }
  });
}

async function testWalFailurePreventsAction() {
  await withTemp(async (dir) => {
    const wal = new HashChainWal(path.join(dir, "events.wal"), { campaignId: "test-campaign" });
    wal.append = () => { throw new Error("fsync unavailable"); };
    let actionCalled = false;
    const perc = new PreExecutionCommitmentCapture({
      wal,
      captureCommitment: async () => commitment(),
      compare: async () => ({ divergent: false }),
    });
    await assert.rejects(
      perc.execute({
        decisionId: "decision-2",
        input: {},
        action: async () => { actionCalled = true; return { input: {}, output: {} }; },
      }),
      /fsync unavailable/
    );
    assert.equal(actionCalled, false);
  });
}

async function testSingleWriterLockFailsClosed() {
  await withTemp(async (dir) => {
    const file = path.join(dir, "events.wal");
    const wal = new HashChainWal(file, { campaignId: "test-campaign" });
    fs.writeFileSync(`${file}.lock`, "held", { mode: 0o600 });
    assert.throws(() => wal.append("blocked", {}), /writer lock unavailable/);
    assert.equal(wal.verify().count, 0);
  });
}

async function testRawEvidenceBindingsArePersisted() {
  await withTemp(async (dir) => {
    const file = path.join(dir, "events.wal");
    const wal = new HashChainWal(file, { campaignId: "test-campaign" });
    const perc = new PreExecutionCommitmentCapture({
      wal,
      captureCommitment: async () => ({
        commitment: commitment(),
        evidence: { request_sha256: sha256("request-a"), response_sha256: sha256("response-a") },
      }),
      compare: async () => ({ divergent: false }),
    });
    await perc.execute({
      decisionId: "decision-evidence",
      input: {},
      action: async () => ({
        input: {},
        output: { conclusion: "alpha" },
        evidence: { request_sha256: sha256("request-b"), response_sha256: sha256("response-b") },
      }),
    });
    const events = wal.verify().events;
    assert.match(events[0].payload.capture_evidence.response_sha256, /^[a-f0-9]{64}$/);
    assert.match(events[1].payload.execution_evidence.response_sha256, /^[a-f0-9]{64}$/);
  });
}

async function testExecutionFailurePreservesCommitment() {
  await withTemp(async (dir) => {
    const file = path.join(dir, "events.wal");
    const wal = new HashChainWal(file, { campaignId: "test-campaign" });
    const perc = new PreExecutionCommitmentCapture({
      wal,
      captureCommitment: async () => commitment(),
      compare: async () => ({ divergent: false }),
    });
    await assert.rejects(
      perc.execute({
        decisionId: "decision-3",
        input: {},
        action: async () => { throw new Error("action crashed"); },
      }),
      /action crashed/
    );
    const verified = wal.verify();
    assert.deepEqual(verified.events.map((event) => event.event_type), [
      "pre_execution_commitment",
      "execution_failed",
    ]);
    assert.equal(verified.events[1].payload.commitment_event_sha256, verified.events[0].event_sha256);
  });
}

async function testTamperAndPartialTailFailClosed() {
  await withTemp(async (dir) => {
    const file = path.join(dir, "events.wal");
    const wal = new HashChainWal(file, { campaignId: "test-campaign" });
    wal.append("sample", { value: 1 });
    const original = fs.readFileSync(file, "utf8");
    fs.writeFileSync(file, original.replace('"value":1', '"value":2'));
    assert.throws(() => wal.verify(), /invalid event hash/);
    fs.writeFileSync(file, original.trimEnd());
    assert.throws(() => wal.verify(), /must end with a newline/);
  });
}

async function testAmbiguousJsonlFailsClosed() {
  await withTemp(async (dir) => {
    const file = path.join(dir, "events.wal");
    const wal = new HashChainWal(file, { campaignId: "test-campaign" });
    wal.append("sample", { value: 1 });
    const original = fs.readFileSync(file, "utf8");
    fs.writeFileSync(file, `${original}\n`);
    assert.throws(() => wal.verify(), /(invalid JSON|not one canonical JSON object)/);
    fs.writeFileSync(file, original.replace('"sequence":1', '"sequence":1,"sequence":1'));
    assert.throws(() => wal.verify(), /not one canonical JSON object/);
  });
}

async function testShortWritesAreCompletedBeforeFsync() {
  await withTemp(async (dir) => {
    const originalWrite = fs.writeSync;
    let writeCalls = 0;
    fs.writeSync = (fd, buffer, offset, length, position) => {
      writeCalls += 1;
      return originalWrite(fd, buffer, offset, Math.min(length, 7), position);
    };
    try {
      const wal = new HashChainWal(path.join(dir, "events.wal"), { campaignId: "test-campaign" });
      wal.append("short-write-probe", { value: "complete" });
      assert.ok(writeCalls > 1);
      assert.equal(wal.verify().count, 1);
    } finally {
      fs.writeSync = originalWrite;
    }
  });
}

async function testFirstWalCreationFsyncsContainingDirectory() {
  await withTemp(async (dir) => {
    const original = HashChainWal.fsyncDirectory;
    const observed = [];
    HashChainWal.fsyncDirectory = (directory) => {
      observed.push(directory);
      return original(directory);
    };
    try {
      const wal = new HashChainWal(path.join(dir, "events.wal"), { campaignId: "test-campaign" });
      wal.append("first", {});
      wal.append("second", {});
      assert.deepEqual(observed, [dir]);
    } finally {
      HashChainWal.fsyncDirectory = original;
    }
  });
}

function testSchemaAndCanonicalization() {
  assert.equal(canonicalJson({ z: 1, a: { y: 2, b: 3 } }), '{"a":{"b":3,"y":2},"z":1}');
  assert.equal(sha256("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert.throws(() => validateCommitment({ ...commitment(), hidden_reasoning: "secret" }), /unknown/);
  assert.throws(() => validateCommitment({ ...commitment(), conclusion: "" }), /conclusion/);
  assert.throws(() => canonicalJson({ bad: undefined }), /undefined/);
}

async function main() {
  testSchemaAndCanonicalization();
  await testCommitPrecedesAction();
  await testFsyncCompletesBeforeActionCallback();
  await testWalFailurePreventsAction();
  await testSingleWriterLockFailsClosed();
  await testRawEvidenceBindingsArePersisted();
  await testExecutionFailurePreservesCommitment();
  await testTamperAndPartialTailFailClosed();
  await testAmbiguousJsonlFailsClosed();
  await testShortWritesAreCompletedBeforeFsync();
  await testFirstWalCreationFsyncsContainingDirectory();
  console.log("test_perc_commitment_capture: ok");
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
