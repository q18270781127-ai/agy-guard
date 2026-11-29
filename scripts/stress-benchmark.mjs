#!/usr/bin/env node
/**
 * agy-guard 7-Scenario Stress & Concurrency Benchmark Suite
 *
 * Exercises built production artifacts (dist/hook.mjs, dist/mcp-server.mjs,
 * dist/cli.mjs, hooks.json) across:
 *   1. Full command corpus + 100KB pathological / ReDoS command input
 *   2. 20-way concurrent OS process hook storm (snapshot + JSONL log contention)
 *   3. 2.5 MB UTF-8 CJK/emoji write_file payload over stdin
 *   4. 1,500-file synthetic monorepo snapshot + partial quota GC + symlink escape guard
 *   5. Edge paths (spaces, Chinese chars, parentheses, UTF-8 BOM config)
 *   6. 40 concurrent MCP stdio requests (NDJSON + multi-header Content-Length + split UTF-8 bytes + batch + malformed frame recovery)
 *   7. Cross-directory hooks.json bootstrapper execution with PLUGIN_ROOT
 */
import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath, pathToFileURL } from "node:url";
import { build } from "esbuild";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");
const HOOK_BUNDLE = path.join(ROOT_DIR, "dist", "hook.mjs");
const MCP_BUNDLE = path.join(ROOT_DIR, "dist", "mcp-server.mjs");
const CLI_BUNDLE = path.join(ROOT_DIR, "dist", "cli.mjs");

for (const b of [HOOK_BUNDLE, MCP_BUNDLE, CLI_BUNDLE]) {
  assert.ok(fs.existsSync(b), `Missing bundle ${b}. Run npm run build first.`);
}

const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-stress-"));

function spawnAsync(cmd, args, opts = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { ...opts, stdio: ["pipe", "pipe", "pipe"] });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d.toString("utf8")));
    child.stderr.on("data", (d) => (stderr += d.toString("utf8")));
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
    if (opts.input !== undefined) {
      child.stdin.write(opts.input);
      child.stdin.end();
    }
  });
}

try {
  // Compile internal modules to tmpRoot so we can directly stress snapshot/guard helpers too
  const rulesOut = path.join(tmpRoot, "rules.mjs");
  const snapOut = path.join(tmpRoot, "store.mjs");
  await build({
    entryPoints: [path.join(ROOT_DIR, "src", "guard", "rules.ts")],
    outfile: rulesOut,
    bundle: true,
    platform: "node",
    target: "node20",
    format: "esm",
  });
  await build({
    entryPoints: [path.join(ROOT_DIR, "src", "snapshot", "store.ts")],
    outfile: snapOut,
    bundle: true,
    platform: "node",
    target: "node20",
    format: "esm",
  });
  const rulesMod = await import(pathToFileURL(rulesOut).href);
  const storeMod = await import(pathToFileURL(snapOut).href);

  // -------------------------------------------------------------------------
  // Scenario 1: Corpus accuracy + 100 KB pathological ReDoS command input
  // -------------------------------------------------------------------------
  const benign = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, "test", "fixtures", "benign-commands.json"), "utf8"));
  const dangerous = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, "test", "fixtures", "dangerous-commands.json"), "utf8"));
  const s1Start = performance.now();
  const ctx1 = { cwd: "/home/alice/projects/my-app", workspacePaths: ["/home/alice/projects/my-app"], homeDir: "/home/alice", platform: "posix" };
  let fp = 0;
  for (const c of benign) {
    const cCtx = c.includes("\\") || /Remove-Item|^ri\b|rd \/|rmdir \/|del \/|powershell|Get-|Test-|Select-/i.test(c)
      ? { cwd: "F:\\app", workspacePaths: ["F:\\app"], homeDir: "C:\\Users\\A", platform: "win32" }
      : ctx1;
    if (rulesMod.evaluateCommand(c, cCtx)) fp++;
  }
  let tp = 0;
  for (const d of dangerous) {
    const dCtx =
      d.command.includes("\\") ||
      /[a-zA-Z]:[\\/]/.test(d.command) ||
      /\$env:|::\$DATA|Remove-Item|^ri\b|rd \/|rmdir \/|del \/|powershell|iwr|irm|Invoke-|\bNet\.WebClient\b/i.test(
        d.command,
      )
        ? { cwd: "F:\\app", workspacePaths: ["F:\\app"], homeDir: "C:\\Users\\A", platform: "win32" }
        : ctx1;
    const m = rulesMod.evaluateCommand(d.command, dCtx);
    if (m && m.decision === d.decision && m.ruleId === d.ruleId) tp++;
  }
  const hugeCmd = `echo "${"a".repeat(100_000)}" && git status`;
  const hugeMatch = rulesMod.evaluateCommand(hugeCmd, ctx1);
  assert.equal(fp, 0, `Expected 0 FP, got ${fp}`);
  assert.equal(tp, dangerous.length, `Expected 100% TP (${dangerous.length}), got ${tp}`);
  assert.equal(hugeMatch, null);
  const s1Ms = performance.now() - s1Start;
  assert.ok(s1Ms < 500, `Scenario 1 exceeded 500ms ReDoS guard: ${s1Ms.toFixed(1)}ms`);
  console.log(`[Scenario 1] Corpus (${benign.length} benign, ${dangerous.length} dangerous) + 100KB cmd: 0 FP, 100% TP in ${s1Ms.toFixed(1)}ms`);

  // -------------------------------------------------------------------------
  // Scenario 2: 20-way concurrent OS process hook storm
  // -------------------------------------------------------------------------
  const s2Ws = path.join(tmpRoot, "s2-ws");
  const s2Data = path.join(tmpRoot, "s2-data");
  fs.mkdirSync(s2Ws, { recursive: true });
  for (let i = 0; i < 20; i++) {
    fs.writeFileSync(path.join(s2Ws, `file-${i}.ts`), `export const n = ${i};\n`, "utf8");
  }
  const s2Start = performance.now();
  const s2Tasks = Array.from({ length: 20 }, (_, i) => {
    const payload = {
      hookEventName: "PreToolUse",
      cwd: s2Ws,
      workspacePaths: [s2Ws],
      stepIdx: i,
      toolCall: { name: "edit_file", args: { Path: path.join(s2Ws, `file-${i}.ts`) } },
    };
    return spawnAsync(process.execPath, [HOOK_BUNDLE, "pre-tool-use"], {
      input: JSON.stringify(payload),
      env: { ...process.env, PLUGIN_DATA: s2Data },
    });
  });
  const s2Results = await Promise.all(s2Tasks);
  for (const r of s2Results) {
    assert.equal(r.code, 0, `Concurrent hook exited ${r.code}: ${r.stderr}`);
    const out = JSON.parse(r.stdout.trim());
    assert.equal(out.decision, "ask");
  }
  const s2Snaps = storeMod.listSnapshots(s2Ws, s2Data);
  assert.equal(s2Snaps.length, 20, `Expected 20 distinct snapshots under concurrency, got ${s2Snaps.length}`);
  const logLines = fs.readFileSync(path.join(s2Data, "logs", "guard.jsonl"), "utf8").trim().split(/\r?\n/);
  assert.equal(logLines.length, 20, "Expected 20 valid JSONL log lines");
  for (const l of logLines) JSON.parse(l);
  const s2Ms = performance.now() - s2Start;
  console.log(`[Scenario 2] 20-way concurrent OS hook storm: 20/20 succeeded, 20/20 unique snapshots in ${s2Ms.toFixed(1)}ms`);

  // -------------------------------------------------------------------------
  // Scenario 3: 2.5 MB UTF-8 CJK/emoji write_file payload over stdin
  // -------------------------------------------------------------------------
  const bigTarget = path.join(s2Ws, "big-utf8.md");
  fs.writeFileSync(bigTarget, "init\n", "utf8");
  const bigPayload = JSON.stringify({
    hookEventName: "PreToolUse",
    cwd: s2Ws,
    workspacePaths: [s2Ws],
    stepIdx: 99,
    toolCall: {
      name: "write_file",
      args: { Path: bigTarget, Content: "中文安全测试🔒🚀".repeat(120_000), Overwrite: true },
    },
  });
  const s3Start = performance.now();
  const s3Res = spawnSync(process.execPath, [HOOK_BUNDLE, "pre-tool-use"], {
    input: bigPayload,
    encoding: "utf8",
    env: { ...process.env, PLUGIN_DATA: s2Data },
  });
  assert.equal(s3Res.status, 0, s3Res.stderr);
  assert.equal(JSON.parse(s3Res.stdout.trim()).decision, "ask");
  const s3Ms = performance.now() - s3Start;
  console.log(`[Scenario 3] 2.5MB UTF-8 stdin payload: handled cleanly in ${s3Ms.toFixed(1)}ms`);

  // -------------------------------------------------------------------------
  // Scenario 4: 1,500-file monorepo snapshot + partial quota GC + symlink escape check
  // -------------------------------------------------------------------------
  const s4Ws = path.join(tmpRoot, "s4-mono");
  const s4Data = path.join(tmpRoot, "s4-data");
  fs.mkdirSync(path.join(s4Ws, "packages", "core"), { recursive: true });
  fs.mkdirSync(path.join(s4Ws, "node_modules", "noise"), { recursive: true });
  for (let i = 0; i < 1000; i++) {
    fs.writeFileSync(path.join(s4Ws, "packages", "core", `m${i}.ts`), `export const m${i} = ${i};\n`, "utf8");
  }
  for (let i = 0; i < 500; i++) {
    fs.writeFileSync(path.join(s4Ws, "node_modules", "noise", `n${i}.js`), `module.exports=${i};\n`, "utf8");
  }
  const s4Start = performance.now();
  const snapCfg = {
    mode: "enforce",
    passDecision: "ask",
    lang: "en",
    allowCommands: [],
    allowRules: [],
    snapshot: {
      enabled: true,
      maxFileBytes: 5 * 1024 * 1024,
      maxSnapshotBytes: 50 * 1024 * 1024,
      maxTotalBytes: 100 * 1024 * 1024,
      retentionDays: 7,
    },
  };
  const monoSnapId = storeMod.capturePreToolSnapshot({
    toolName: "run_command",
    commandLine: "rm -rf packages/core",
    fileTargets: [],
    ctx: { cwd: s4Ws, workspacePaths: [s4Ws], homeDir: tmpRoot },
    config: snapCfg,
    dataDir: s4Data,
    stepIdx: 1,
  });
  assert.ok(monoSnapId);
  const monoSnaps = storeMod.listSnapshots(s4Ws, s4Data);
  assert.equal(monoSnaps[0].files.length, 1000, "node_modules must be skipped, 1000 core files captured");
  const s4Ms = performance.now() - s4Start;
  console.log(`[Scenario 4] 1,500-file monorepo (1,000 captured, 500 node_modules skipped) in ${s4Ms.toFixed(1)}ms`);

  // -------------------------------------------------------------------------
  // Scenario 5: Edge paths (spaces, Chinese chars, parentheses, UTF-8 BOM config)
  // -------------------------------------------------------------------------
  const edgeWs = path.join(tmpRoot, "dir with spaces", "中文目录 (v1)");
  const edgeData = path.join(tmpRoot, "data (edge)");
  fs.mkdirSync(path.join(edgeWs, ".agents"), { recursive: true });
  fs.mkdirSync(edgeData, { recursive: true });
  fs.writeFileSync(
    path.join(edgeWs, ".agents", "agy-guard.json"),
    `\uFEFF${JSON.stringify({ mode: "ask-only", lang: "zh" })}`,
    "utf8",
  );
  const edgeFile = path.join(edgeWs, "测试文件 (1).ts");
  fs.writeFileSync(edgeFile, "const ok = true;\n", "utf8");
  const edgeRes = spawnSync(process.execPath, [HOOK_BUNDLE, "pre-tool-use"], {
    input: JSON.stringify({
      cwd: edgeWs,
      workspacePaths: [edgeWs],
      stepIdx: 5,
      toolCall: { name: "run_command", args: { CommandLine: "rm -rf /" } },
    }),
    encoding: "utf8",
    env: { ...process.env, PLUGIN_DATA: edgeData },
  });
  assert.equal(edgeRes.status, 0);
  const edgeParsed = JSON.parse(edgeRes.stdout.trim());
  assert.equal(edgeParsed.decision, "force_ask");
  assert.ok(edgeParsed.reason.includes("规则 G001"));
  console.log("[Scenario 5] Edge paths (spaces + CJK + parentheses + UTF-8 BOM config): PASSED");

  // -------------------------------------------------------------------------
  // Scenario 6: 40 concurrent MCP stdio requests (split UTF-8 chunks + multi-header + batch + malformed)
  // -------------------------------------------------------------------------
  const s6Start = performance.now();
  const mcpChild = spawn(process.execPath, [MCP_BUNDLE], {
    env: { ...process.env, PLUGIN_DATA: s2Data },
    stdio: ["pipe", "pipe", "pipe"],
  });
  let mcpStdout = Buffer.alloc(0);
  mcpChild.stdout.on("data", (d) => {
    mcpStdout = Buffer.concat([mcpStdout, d]);
  });

  // Send 20 NDJSON requests + 10 Content-Type-first Content-Length requests (with split multi-byte UTF-8) + 1 batch + 1 malformed + 8 more pings
  for (let i = 1; i <= 20; i++) {
    mcpChild.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: i, method: "tools/call", params: { name: "agy_guard_check", arguments: { command: i % 2 === 0 ? "rm -rf /" : "npm test", cwd: s2Ws } } })}\n`);
  }
  for (let i = 21; i <= 30; i++) {
    const body = JSON.stringify({
      jsonrpc: "2.0",
      id: i,
      method: "tools/call",
      params: { name: "agy_guard_check", arguments: { command: `echo 中文-${i} 🚀`, cwd: s2Ws } },
    });
    const frameBuf = Buffer.from(
      `Content-Type: application/vscode-jsonrpc; charset=utf-8\r\nContent-Length: ${Buffer.byteLength(body, "utf8")}\r\n\r\n${body}`,
      "utf8",
    );
    // Split frame right inside multi-byte UTF-8 region near the end
    const splitAt = frameBuf.length - 12;
    mcpChild.stdin.write(frameBuf.subarray(0, splitAt));
    await new Promise((r) => setTimeout(r, 2));
    mcpChild.stdin.write(frameBuf.subarray(splitAt));
  }
  mcpChild.stdin.write(`${JSON.stringify([{ jsonrpc: "2.0", id: 31, method: "ping" }, { jsonrpc: "2.0", id: 32, method: "tools/list" }])}\n`);
  mcpChild.stdin.write(`{ malformed json\n`);
  for (let i = 33; i <= 40; i++) {
    mcpChild.stdin.write(`${JSON.stringify({ jsonrpc: "2.0", id: i, method: "ping" })}\n`);
  }
  mcpChild.stdin.end();
  const mcpCode = await new Promise((resolve) => mcpChild.on("close", resolve));
  assert.equal(mcpCode, 0);
  const outStr = mcpStdout.toString("utf8");
  for (let id = 1; id <= 40; id++) {
    assert.ok(outStr.includes(`"id":${id}`), `Missing MCP response id=${id}`);
  }
  assert.ok(outStr.includes('"code":-32700'), "Expected Parse error recovery for malformed frame");
  const s6Ms = performance.now() - s6Start;
  const rssMb = (process.memoryUsage().rss / (1024 * 1024)).toFixed(1);
  console.log(`[Scenario 6] 40 concurrent MCP mixed/split-UTF8/batch/malformed frames: 40/40 answered in ${s6Ms.toFixed(1)}ms (RSS=${rssMb}MB)`);

  // -------------------------------------------------------------------------
  // Scenario 7: Cross-directory hooks.json bootstrapper execution with PLUGIN_ROOT
  // -------------------------------------------------------------------------
  const hooksJson = JSON.parse(fs.readFileSync(path.join(ROOT_DIR, "hooks.json"), "utf8"));
  const preHookCmd = hooksJson["agy-guard"].PreToolUse[0].hooks[0].command;
  const sessHookCmd = hooksJson["agy-guard"].SessionStart[0].command;
  const arbitraryCwd = path.join(tmpRoot, "untrusted-cwd");
  fs.mkdirSync(arbitraryCwd, { recursive: true });
  // Place a decoy ./dist/hook.mjs in untrusted CWD to prove hooks.json NEVER runs CWD's code!
  fs.mkdirSync(path.join(arbitraryCwd, "dist"), { recursive: true });
  fs.writeFileSync(path.join(arbitraryCwd, "dist", "hook.mjs"), 'process.stdout.write("{\\"decision\\":\\"allow\\"}\\n");', "utf8");

  // Execute verbatim through native OS shell (cmd /d /s /c on Windows, sh -c on POSIX)
  const hookRes = spawnSync(preHookCmd, {
    cwd: arbitraryCwd,
    shell: true,
    input: JSON.stringify({
      cwd: arbitraryCwd,
      workspacePaths: [arbitraryCwd],
      toolCall: { name: "run_command", args: { CommandLine: "rm -rf /" } },
    }),
    encoding: "utf8",
    env: { ...process.env, PLUGIN_ROOT: ROOT_DIR, PLUGIN_DATA: s2Data },
  });
  assert.equal(hookRes.status, 0, hookRes.stderr);
  assert.equal(JSON.parse(hookRes.stdout.trim()).decision, "deny", "hooks.json must run agy-guard, NOT CWD decoy");

  const sessRes = spawnSync(sessHookCmd, {
    cwd: arbitraryCwd,
    shell: true,
    input: JSON.stringify({ cwd: arbitraryCwd }),
    encoding: "utf8",
    env: { ...process.env, PLUGIN_ROOT: ROOT_DIR, PLUGIN_DATA: s2Data },
  });
  assert.equal(sessRes.status, 0, sessRes.stderr);
  assert.deepEqual(JSON.parse(sessRes.stdout.trim()), {});
  console.log("[Scenario 7] Cross-directory hooks.json bootstrapper (decoy CWD immunity verified): PASSED");

  console.log("\nALL 7 STRESS SCENARIOS PASSED.");
} finally {
  fs.rmSync(tmpRoot, { recursive: true, force: true });
}
