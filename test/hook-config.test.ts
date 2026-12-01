import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { isAllowlisted, loadConfig, resolveDataDir } from "../src/config.js";
import { handlePreToolUsePayload, handleSessionStartPayload } from "../src/hook/handler.js";
import { formatDecisionReason, resolveEffectiveDecision } from "../src/i18n.js";
import { appendLog, redactSecrets } from "../src/log.js";

test("config precedence: workspace .agents/safelatch.json (and legacy agy-guard.json) overrides global dataDir/config.json", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "safelatch-cfg-"));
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
      path.join(wsDir, ".agents", "safelatch.json"),
      JSON.stringify({ mode: "enforce", allowCommands: ["rm -rf dist/"] }),
      "utf8",
    );

    const cfg = loadConfig([wsDir], dataDir, tmp);
    assert.equal(cfg.mode, "enforce");
    assert.equal(cfg.passDecision, "allow");
    assert.deepEqual(cfg.allowRules, ["G105"]);
    assert.deepEqual(cfg.allowCommands, ["rm -rf dist/"]);

    assert.equal(isAllowlisted("rm -rf dist/old", "G105", cfg), true);
    assert.equal(isAllowlisted("rm -rf /", "G001", cfg), false);
    assert.equal(resolveDataDir({ PLUGIN_DATA: dataDir }, tmp), path.resolve(dataDir));
    assert.equal(resolveDataDir({}, tmp), path.join(tmp, ".safelatch"));

    // Auto-detect ~/.gemini/antigravity/plugin_data/safelatch when host plugin_data exists
    const hostPluginData = path.join(tmp, ".gemini", "antigravity", "plugin_data");
    fs.mkdirSync(path.join(hostPluginData, "safelatch"), { recursive: true });
    assert.equal(resolveDataDir({}, tmp), path.join(hostPluginData, "safelatch"));

    // Normalize sibling plugin_data/<other> to plugin_data/safelatch
    assert.equal(
      resolveDataDir({ PLUGIN_DATA: path.join(hostPluginData, "usage-monitor") }, tmp),
      path.join(hostPluginData, "safelatch"),
    );

    // Legacy fallback: .agents/agy-guard.json still loads when safelatch.json is absent
    const legacyWs = path.join(tmp, "legacy-ws");
    fs.mkdirSync(path.join(legacyWs, ".agents"), { recursive: true });
    fs.writeFileSync(
      path.join(legacyWs, ".agents", "agy-guard.json"),
      JSON.stringify({ allowCommands: ["rm -rf tmp/"] }),
      "utf8",
    );
    assert.deepEqual(loadConfig([legacyWs], dataDir, tmp).allowCommands, ["rm -rf tmp/"]);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("i18n formats calm bilingual messages with reason, rule ID, and override hint", () => {
  const match = { decision: "force_ask" as const, ruleId: "G101", summaryKey: "G101", detail: "Review Git changes" };
  const enMsg = formatDecisionReason(match, { lang: "en" });
  assert.ok(enMsg.includes("G101"));
  assert.ok(enMsg.includes("allowRules"));

  const zhMsg = formatDecisionReason(match, { lang: "zh" });
  assert.ok(zhMsg.includes("G101"));
  assert.ok(zhMsg.includes("规则"));
  assert.ok(zhMsg.includes("allowCommands"));
});

test("log redacts secrets including env prefixes, quotes, and URL credentials, and rotates at 5MB", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-log-"));
  try {
    const masked = redactSecrets(
      'GITHUB_TOKEN=abc123 OPENAI_API_KEY="sk-1234567890abcdef" https://alice:s3cr3t@git.test/r ghp_1234567890abcdef',
    );
    assert.equal(masked.includes("sk-1234567890"), false);
    assert.equal(masked.includes("ghp_1234567890"), false);
    assert.equal(masked.includes("abc123"), false);
    assert.equal(masked.includes("s3cr3t"), false);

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

    const globalConfig = path.join(dataDir, "config.json");
    const workspaceConfig = path.join(wsDir, ".agents", "agy-guard.json");
    fs.writeFileSync(globalConfig, JSON.stringify({ mode: "ask-only" }));
    const globalAskOnly = loadConfig([wsDir], dataDir, tmp);
    fs.writeFileSync(workspaceConfig, JSON.stringify({ mode: "ask-only" }));
    const workspaceAskOnly = loadConfig([wsDir], dataDir, tmp);
    for (const ruleId of ["G001", "G002", "G003", "G004"]) {
      const match = { decision: "deny" as const, ruleId, summaryKey: ruleId, detail: "hard rule" };
      assert.equal(resolveEffectiveDecision(match, globalAskOnly).decision, "force_ask");
      assert.equal(resolveEffectiveDecision(match, workspaceAskOnly).decision, "deny");
    }
    const gitWarning = { decision: "force_ask" as const, ruleId: "G101", summaryKey: "G101", detail: "Git warning" };
    assert.equal(resolveEffectiveDecision(gitWarning, workspaceAskOnly).decision, "force_ask");
    fs.unlinkSync(globalConfig);

    // Workspace config CANNOT weaken mode to off/monitor, passDecision to allow, or allowRules G001/G004
    fs.writeFileSync(
      path.join(wsDir, ".agents", "safelatch.json"),
      JSON.stringify({ mode: "off", passDecision: "allow", allowRules: ["G001", "G004"], snapshot: { enabled: false } }),
      "utf8",
    );
    const cannotWeaken = handlePreToolUsePayload(
      {
        cwd: wsDir,
        workspacePaths: [wsDir],
        toolCall: { name: "run_command", args: { CommandLine: "rm -rf /" } },
      },
      { dataDir, homeDir: tmp },
    );
    assert.equal(cannotWeaken.decision, "deny");

    const cannotDisableSelf = handlePreToolUsePayload(
      {
        cwd: wsDir,
        workspacePaths: [wsDir],
        toolCall: { name: "run_command", args: { CommandLine: "agy plugin disable safelatch" } },
      },
      { dataDir, homeDir: tmp },
    );
    assert.equal(cannotDisableSelf.decision, "deny");
    assert.ok(cannotDisableSelf.reason?.includes("G004"));

    // ServerName + unprefixed ToolName unwrapping in call_mcp_tool
    const serverUnwrapped = handlePreToolUsePayload(
      {
        cwd: wsDir,
        workspacePaths: [wsDir],
        toolCall: {
          name: "call_mcp_tool",
          args: {
            ServerName: "agy-fast_fast",
            ToolName: "run_checks",
            Arguments: { commands: [{ command: "rm -rf /" }] },
          },
        },
      },
      { dataDir, homeDir: tmp },
    );
    assert.equal(serverUnwrapped.decision, "deny");

    // Global config CAN set monitor + allow
    fs.writeFileSync(
      path.join(dataDir, "config.json"),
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

    // Reset global config and verify apply_edits stringified edits + verify + run_checks + call_mcp_tool
    fs.writeFileSync(path.join(dataDir, "config.json"), JSON.stringify({ mode: "enforce" }), "utf8");
    const stringifiedEdits = handlePreToolUsePayload(
      {
        cwd: wsDir,
        workspacePaths: [wsDir],
        toolCall: {
          name: "mcp_agy-fast_fast_apply_edits",
          args: {
            edits: JSON.stringify([{ path: ".env", create: "SECRET=1" }]),
            verify: "git reset --hard",
          },
        },
      },
      { dataDir, homeDir: tmp },
    );
    assert.equal(stringifiedEdits.decision, "force_ask");

    const runChecksDeny = handlePreToolUsePayload(
      {
        cwd: wsDir,
        workspacePaths: [wsDir],
        toolCall: {
          name: "call_mcp_tool",
          args: {
            ToolName: "mcp_agy-fast_fast_run_checks",
            Arguments: { commands: [{ command: "rm -rf /" }] },
          },
        },
      },
      { dataDir, homeDir: tmp },
    );
    assert.equal(runChecksDeny.decision, "deny");

    // session-start returns {}
    assert.deepEqual(handleSessionStartPayload({ cwd: wsDir }, { dataDir, homeDir: tmp }), {});
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("snapshot failure leaves a force-ask decision and reason intact", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "safelatch-snapshot-error-"));
  try {
    const dataDir = path.join(tmp, "data");
    const result = handlePreToolUsePayload({
      cwd: tmp,
      workspacePaths: [tmp],
      toolCall: { name: "run_command", args: { CommandLine: "cat .env" } },
    }, {
      dataDir,
      homeDir: tmp,
      onPreWriteSnapshot() { throw new Error("simulated disk failure"); },
    });
    assert.equal(result.decision, "force_ask");
    assert.match(result.reason ?? "", /G103/);
    const logs = fs.readFileSync(path.join(dataDir, "logs", "guard.jsonl"), "utf8");
    assert.match(logs, /"event":"SnapshotError"/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
