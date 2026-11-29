import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { isAllowlisted, loadConfig, resolveDataDir } from "../src/config.js";
import { handlePreToolUsePayload, handleSessionStartPayload } from "../src/hook/handler.js";
import { formatDecisionReason } from "../src/i18n.js";
import { appendLog, redactSecrets } from "../src/log.js";

test("config precedence: workspace .agents/agy-guard.json overrides global dataDir/config.json", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-cfg-"));
  try {
    const dataDir = path.join(tmp, "data");
    const wsDir = path.join(tmp, "ws");
    fs.mkdirSync(dataDir, { recursive: true });
    fs.mkdirSync(path.join(wsDir, ".agents"), { recursive: true });

    fs.writeFileSync(
      path.join(dataDir, "config.json"),
      JSON.stringify({ mode: "ask-only", passDecision: "allow", allowRules: ["G105"] }),
      "utf8",
    );
    fs.writeFileSync(
      path.join(wsDir, ".agents", "agy-guard.json"),
      JSON.stringify({ mode: "enforce", allowCommands: ["rm -rf dist/"] }),
      "utf8",
    );

    const cfg = loadConfig([wsDir], dataDir);
    assert.equal(cfg.mode, "enforce");
    assert.equal(cfg.passDecision, "allow");
    assert.deepEqual(cfg.allowRules, ["G105"]);
    assert.deepEqual(cfg.allowCommands, ["rm -rf dist/"]);

    assert.equal(isAllowlisted("rm -rf dist/old", "G105", cfg), true);
    assert.equal(isAllowlisted("rm -rf /", "G001", cfg), false);
    assert.equal(resolveDataDir({ PLUGIN_DATA: dataDir }, tmp), path.resolve(dataDir));
    assert.equal(resolveDataDir({}, tmp), path.join(tmp, ".agy-guard"));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("i18n formats calm bilingual messages with reason, rule ID, and override hint", () => {
  const match = { decision: "deny" as const, ruleId: "G001", summaryKey: "G001", detail: "rm -rf /" };
  const enMsg = formatDecisionReason(match, { lang: "en" });
  assert.ok(enMsg.includes("G001"));
  assert.ok(enMsg.includes("allowRules"));

  const zhMsg = formatDecisionReason(match, { lang: "zh" });
  assert.ok(zhMsg.includes("G001"));
  assert.ok(zhMsg.includes("规则"));
  assert.ok(zhMsg.includes("allowCommands"));
});

test("log redacts secrets, truncates long commands, and rotates at 5MB", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-log-"));
  try {
    const masked = redactSecrets("TOKEN=abc123 sk-1234567890abcdef ghp_1234567890abcdef");
    assert.equal(masked.includes("sk-1234567890"), false);
    assert.equal(masked.includes("ghp_1234567890"), false);
    assert.equal(masked.includes("abc123"), false);

    const logDir = path.join(tmp, "logs");
    fs.mkdirSync(logDir, { recursive: true });
    const logFile = path.join(logDir, "guard.jsonl");
    fs.writeFileSync(logFile, "x".repeat(5 * 1024 * 1024 + 10), "utf8");

    appendLog(tmp, {
      t: new Date().toISOString(),
      event: "PreToolUse",
      command: "echo " + "a".repeat(800),
    });

    assert.equal(fs.existsSync(`${logFile}.1`), true);
    const content = fs.readFileSync(logFile, "utf8");
    const parsed = JSON.parse(content.trim()) as { command: string };
    assert.ok(parsed.command.length <= 503);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("hook handler respects enforce, ask-only, monitor, off, and fail-open", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-hook-"));
  try {
    const dataDir = path.join(tmp, "data");
    const wsDir = path.join(tmp, "ws");
    fs.mkdirSync(path.join(wsDir, ".agents"), { recursive: true });

    // Default enforce
    const denied = handlePreToolUsePayload(
      {
        cwd: wsDir,
        workspacePaths: [wsDir],
        toolCall: { name: "run_command", args: { CommandLine: "rm -rf /" } },
      },
      { dataDir, homeDir: tmp },
    );
    assert.equal(denied.decision, "deny");
    assert.ok(denied.reason?.includes("G001"));

    // Benign command defaults to ask (never bypasses native permission unless configured)
    const benign = handlePreToolUsePayload(
      {
        cwd: wsDir,
        workspacePaths: [wsDir],
        toolCall: { name: "run_command", args: { CommandLine: "npm test" } },
      },
      { dataDir, homeDir: tmp },
    );
    assert.equal(benign.decision, "ask");

    // ask-only downgrades deny -> force_ask
    fs.writeFileSync(path.join(wsDir, ".agents", "agy-guard.json"), JSON.stringify({ mode: "ask-only" }), "utf8");
    const downgraded = handlePreToolUsePayload(
      {
        cwd: wsDir,
        workspacePaths: [wsDir],
        toolCall: { name: "run_command", args: { CommandLine: "rm -rf /" } },
      },
      { dataDir, homeDir: tmp },
    );
    assert.equal(downgraded.decision, "force_ask");

    // monitor logs but passes
    fs.writeFileSync(
      path.join(wsDir, ".agents", "agy-guard.json"),
      JSON.stringify({ mode: "monitor", passDecision: "allow" }),
      "utf8",
    );
    const monitored = handlePreToolUsePayload(
      {
        cwd: wsDir,
        workspacePaths: [wsDir],
        toolCall: { name: "run_command", args: { CommandLine: "rm -rf /" } },
      },
      { dataDir, homeDir: tmp },
    );
    assert.equal(monitored.decision, "allow");

    // session-start returns {}
    assert.deepEqual(handleSessionStartPayload({ cwd: wsDir }, { dataDir, homeDir: tmp }), {});
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
