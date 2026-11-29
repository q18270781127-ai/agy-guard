import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { processJsonRpcRequest } from "../src/mcp/core.js";

test("MCP exposes exact 4 read-only tools (no restore) and handles initialize/tools/call", () => {
  const initResp = processJsonRpcRequest({
    jsonrpc: "2.0",
    id: 1,
    method: "initialize",
    params: { protocolVersion: "2025-03-26" },
  }) as { result: { protocolVersion: string; serverInfo: { name: string } } };
  assert.equal(initResp.result.protocolVersion, "2025-03-26");
  assert.equal(initResp.result.serverInfo.name, "agy-guard");

  const listResp = processJsonRpcRequest({
    jsonrpc: "2.0",
    id: 2,
    method: "tools/list",
  }) as { result: { tools: Array<{ name: string }> } };

  const names = listResp.result.tools.map((t) => t.name);
  assert.deepEqual(names, [
    "agy_guard_check",
    "agy_guard_audit",
    "agy_guard_snapshots",
    "agy_guard_diff",
  ]);
  assert.equal(names.includes("agy_guard_restore"), false);

  const checkResp = processJsonRpcRequest({
    jsonrpc: "2.0",
    id: 3,
    method: "tools/call",
    params: { name: "agy_guard_check", arguments: { command: "rm -rf /" } },
  }) as { result: { content: Array<{ text: string }>; isError: boolean } };
  assert.equal(checkResp.result.isError, false);
  assert.ok(checkResp.result.content[0]?.text.includes("G001"));
});

test("bundled dist/mcp-server.mjs handles both newline-JSON and Content-Length framing over stdio", () => {
  const mcpBundle = path.join(process.cwd(), "dist", "mcp-server.mjs");
  assert.equal(fs.existsSync(mcpBundle), true);

  // 1. Newline-delimited JSON
  const req1 = JSON.stringify({ jsonrpc: "2.0", id: 10, method: "ping" });
  const res1 = spawnSync(process.execPath, [mcpBundle], {
    input: `${req1}\n`,
    encoding: "utf8",
  });
  assert.equal(res1.status, 0);
  const parsed1 = JSON.parse(res1.stdout.trim()) as { id: number; result: unknown };
  assert.equal(parsed1.id, 10);

  // 2. Content-Length framing
  const body = JSON.stringify({ jsonrpc: "2.0", id: 20, method: "tools/list" });
  const framed = `Content-Length: ${Buffer.byteLength(body, "utf8")}\r\n\r\n${body}`;
  const res2 = spawnSync(process.execPath, [mcpBundle], {
    input: framed,
    encoding: "utf8",
  });
  assert.equal(res2.status, 0);
  assert.ok(res2.stdout.includes("Content-Length:"));
  assert.ok(res2.stdout.includes("agy_guard_audit"));
});

test("scripts/install.mjs cleanly installs, reports status, and uninstalls in isolated temp dir", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-inst-"));
  try {
    const targetDir = path.join(tmp, "plugins", "agy-guard");
    const configPath = path.join(tmp, "config.json");
    const installer = path.join(process.cwd(), "scripts", "install.mjs");

    const inst = spawnSync(process.execPath, [installer, "install", "--target", targetDir, "--config", configPath], {
      encoding: "utf8",
    });
    assert.equal(inst.status, 0, inst.stderr);
    assert.equal(fs.existsSync(path.join(targetDir, "plugin.json")), true);
    assert.equal(fs.existsSync(path.join(targetDir, "hooks.json")), true);
    assert.equal(fs.existsSync(path.join(targetDir, "dist", "hook.mjs")), true);

    const cfgAfterInstall = JSON.parse(fs.readFileSync(configPath, "utf8")) as {
      plugins: Record<string, { enabled: boolean }>;
    };
    assert.equal(cfgAfterInstall.plugins["agy-guard"]?.enabled, true);

    const st = spawnSync(process.execPath, [installer, "status", "--target", targetDir, "--config", configPath], {
      encoding: "utf8",
    });
    assert.equal(st.status, 0);
    assert.ok(st.stdout.includes('"installed": true'));

    const uninst = spawnSync(process.execPath, [installer, "uninstall", "--target", targetDir, "--config", configPath], {
      encoding: "utf8",
    });
    assert.equal(uninst.status, 0, uninst.stderr);
    assert.equal(fs.existsSync(targetDir), false);

    const cfgAfterUninstall = JSON.parse(fs.readFileSync(configPath, "utf8")) as {
      plugins: Record<string, unknown>;
    };
    assert.equal("agy-guard" in cfgAfterUninstall.plugins, false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
