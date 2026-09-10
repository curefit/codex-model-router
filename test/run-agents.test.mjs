import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, statSync, symlinkSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";

import {
  persistAgentOutput,
  prepareAgentOutputDirectory,
} from "../src/run-agents.mjs";

test("agent output directory and logs are private", () => {
  const root = mkdtempSync(path.join(os.tmpdir(), "codex-router-agent-output-"));
  try {
    const logs = prepareAgentOutputDirectory(root);
    if (process.platform !== "win32") {
      assert.equal(statSync(logs).mode & 0o777, 0o700);
    }
    const log = path.join(logs, "agent.log");
    persistAgentOutput(log, "sensitive test output\n");
    assert.equal(readFileSync(log, "utf8"), "sensitive test output\n");
    if (process.platform !== "win32") {
      assert.equal(statSync(log).mode & 0o777, 0o600);
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("agent output rejects a symbolic-link logs directory", () => {
  if (process.platform === "win32") return;
  const root = mkdtempSync(path.join(os.tmpdir(), "codex-router-agent-symlink-"));
  const target = mkdtempSync(path.join(os.tmpdir(), "codex-router-agent-target-"));
  try {
    const logs = path.join(root, "logs");
    symlinkSync(target, logs, "dir");
    assert.throws(() => prepareAgentOutputDirectory(root), /symbolic links/);
  } finally {
    rmSync(root, { recursive: true, force: true });
    rmSync(target, { recursive: true, force: true });
  }
});
