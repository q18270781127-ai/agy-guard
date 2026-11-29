import { build } from "esbuild";
import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const hookBundle = path.join(rootDir, "dist", "hook.mjs");

if (!fs.existsSync(hookBundle)) {
  console.error("dist/hook.mjs not found. Run `npm run build` first.");
  process.exit(1);
}

function percentile(sorted, ratio) {
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(sorted.length * ratio) - 1));
  return sorted[idx];
}

const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "agy-guard-bench-"));
const tempDataDir = path.join(tempDir, "data");
fs.mkdirSync(tempDataDir, { recursive: true });

const payloads = [
  {
    hookEventName: "PreToolUse",
    cwd: rootDir,
    workspacePaths: [rootDir],
    stepIdx: 1,
    toolCall: { name: "run_command", args: { CommandLine: "npm test" } },
  },
  {
    hookEventName: "PreToolUse",
    cwd: rootDir,
    workspacePaths: [rootDir],
    stepIdx: 2,
    toolCall: { name: "write_file", args: { Path: path.join(rootDir, "src", "demo.ts") } },
  },
  {
    hookEventName: "PreToolUse",
    cwd: rootDir,
    workspacePaths: [rootDir],
    stepIdx: 3,
    toolCall: { name: "run_command", args: { CommandLine: "rm -rf /" } },
  },
];

let baselineTimes = [];
let wallTimes = [];
let inProcTimes = [];

try {
  // 1. Bare Node process spawn baseline (10 runs)
  for (let i = 0; i < 10; i++) {
    const s = performance.now();
    const res = spawnSync(process.execPath, ["-e", ""], { encoding: "utf8" });
    const elapsed = performance.now() - s;
    if (res.status !== 0) throw new Error("Bare node baseline failed");
    baselineTimes.push(elapsed);
  }

  // 2. End-to-end hook.mjs cold spawn wall-clock (20 runs)
  for (let i = 0; i < 20; i++) {
    const payload = payloads[i % payloads.length];
    const s = performance.now();
    const res = spawnSync(process.execPath, [hookBundle, "pre-tool-use"], {
      input: JSON.stringify(payload),
      encoding: "utf8",
      env: { ...process.env, PLUGIN_DATA: tempDataDir },
    });
    const elapsed = performance.now() - s;
    if (res.status !== 0) {
      throw new Error(`Hook failed on iteration ${i}: ${res.stderr}`);
    }
    wallTimes.push(elapsed);
  }

  // 3. In-process handlePreToolUsePayload latency (50 runs)
  const handlerOut = path.join(tempDir, "handler.mjs");
  await build({
    entryPoints: [path.join(rootDir, "src", "hook", "handler.ts")],
    outfile: handlerOut,
    bundle: true,
    platform: "node",
    target: "node20",
    format: "esm",
    minify: false,
  });
  const mod = await import(pathToFileURL(handlerOut).href);
  for (let i = 0; i < 50; i++) {
    const payload = payloads[i % payloads.length];
    const s = performance.now();
    mod.handlePreToolUsePayload(payload, { dataDir: tempDataDir, homeDir: tempDir });
    inProcTimes.push(performance.now() - s);
  }
} finally {
  fs.rmSync(tempDir, { recursive: true, force: true });
}

baselineTimes.sort((a, b) => a - b);
wallTimes.sort((a, b) => a - b);
inProcTimes.sort((a, b) => a - b);

const baselineP50 = percentile(baselineTimes, 0.5);
const baselineP95 = percentile(baselineTimes, 0.95);
const wallP50 = percentile(wallTimes, 0.5);
const wallP95 = percentile(wallTimes, 0.95);
const inProcP50 = percentile(inProcTimes, 0.5);
const inProcP95 = percentile(inProcTimes, 0.95);
const incrementalOverhead = wallP95 - baselineP50;
const wallLimit = process.platform === "win32" ? 300 : 150;

console.log(`Platform: ${process.platform}`);
console.log(`  Bare Node baseline (10 runs):   p50=${baselineP50.toFixed(1)}ms, p95=${baselineP95.toFixed(1)}ms`);
console.log(`  Hook cold-spawn wall (20 runs): p50=${wallP50.toFixed(1)}ms, p95=${wallP95.toFixed(1)}ms (limit <= ${wallLimit}ms)`);
console.log(`  Incremental agy-guard overhead: ${incrementalOverhead.toFixed(1)}ms (wallP95 - baselineP50, limit <= 80ms)`);
console.log(`  In-process handler (50 runs):   p50=${inProcP50.toFixed(2)}ms, p95=${inProcP95.toFixed(2)}ms (limit <= 25ms)`);

if (inProcP95 > 25) {
  console.error(`FAIL: inProcP95 (${inProcP95.toFixed(2)}ms) > 25ms`);
  process.exit(1);
}
if (incrementalOverhead > 80) {
  console.error(`FAIL: incremental overhead (${incrementalOverhead.toFixed(1)}ms) > 80ms`);
  process.exit(1);
}
if (wallP95 > wallLimit) {
  console.error(`FAIL: wallP95 (${wallP95.toFixed(1)}ms) > ${wallLimit}ms`);
  process.exit(1);
}
