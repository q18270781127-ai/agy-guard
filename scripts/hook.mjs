#!/usr/bin/env node
// SafeLatch PreToolUse/SessionStart entrypoint wrapper (zero dependencies)
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const mode = process.argv[2] ?? "pre-tool-use";
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const pluginRoot = path.resolve(__dirname, "..");
const manifestPath = path.join(pluginRoot, "plugin.json");
const bundlePath = path.join(pluginRoot, "dist", "hook.mjs");

function failSafe(reason) {
  if (mode === "session-start") {
    process.stdout.write("{}\n");
    return;
  }
  if (mode === "claude-pre-tool-use") {
    process.stdout.write(JSON.stringify({
      hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "ask", permissionDecisionReason: reason },
    }) + "\n");
  } else if (mode.startsWith("cursor-before-")) {
    process.stdout.write(JSON.stringify({ permission: "ask", user_message: reason, agent_message: reason }) + "\n");
  } else {
    process.stdout.write(`${JSON.stringify({ decision: "ask", reason })}\n`);
  }
}

let validRoot = false;
try {
  if (fs.existsSync(manifestPath) && fs.existsSync(bundlePath)) {
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    validRoot = manifest && manifest.name === "safelatch";
  }
} catch {
  validRoot = false;
}

if (!validRoot) {
  failSafe("[safelatch] Hook bundle or manifest unavailable; asking for confirmation.");
} else {
  try {
    await import(pathToFileURL(bundlePath).href);
  } catch {
    failSafe("[safelatch] Failed to load hook bundle; asking for confirmation.");
  }
}
