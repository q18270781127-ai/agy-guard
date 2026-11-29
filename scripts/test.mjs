import { build } from "esbuild";
import { spawnSync } from "node:child_process";
import { promises as fs } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const rootDir = path.resolve(__dirname, "..");
const testDir = path.join(rootDir, "test");
const testDistDir = path.join(rootDir, ".test-dist");

await import("./build.mjs");

async function findTestFiles(dir) {
  const entries = await fs.readdir(dir, { withFileTypes: true });
  const files = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await findTestFiles(full)));
    } else if (entry.isFile() && entry.name.endsWith(".test.ts")) {
      files.push(full);
    }
  }
  return files.sort();
}

await fs.rm(testDistDir, { recursive: true, force: true });
await fs.mkdir(testDistDir, { recursive: true });

const testFiles = await findTestFiles(testDir);
if (testFiles.length === 0) {
  console.error("No test files found.");
  process.exit(1);
}

const outFiles = [];
for (const file of testFiles) {
  const rel = path.relative(testDir, file);
  const out = path.join(testDistDir, rel.replace(/\.ts$/, ".mjs"));
  await fs.mkdir(path.dirname(out), { recursive: true });
  await build({
    entryPoints: [file],
    outfile: out,
    bundle: true,
    platform: "node",
    target: "node20",
    format: "esm",
    minify: false,
    sourcemap: false,
  });
  outFiles.push(out);
}

const result = spawnSync(process.execPath, ["--test", ...outFiles], {
  cwd: rootDir,
  stdio: "inherit",
});

process.exit(result.status ?? 1);
