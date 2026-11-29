import assert from "node:assert/strict";
import { promises as fs } from "node:fs";
import path from "node:path";
import test from "node:test";

const ROOT_DIR = process.cwd();
const FORBIDDEN_PATTERNS: Array<{ label: string; regex: RegExp }> = [
  { label: "child_process", regex: /\bchild_process\b/ },
  { label: "node:net", regex: /\bnode:net\b/ },
  { label: "node:http", regex: /\bnode:http\b/ },
  { label: "node:https", regex: /\bnode:https\b/ },
  { label: "node:tls", regex: /\bnode:tls\b/ },
  { label: "node:dns", regex: /\bnode:dns\b/ },
  { label: "dgram", regex: /\bdgram\b/ },
  { label: "fetch(", regex: /\bfetch\s*\(/ },
  { label: 'import "net"', regex: /from\s+["']net["']/ },
  { label: 'import "http"', regex: /from\s+["']http["']/ },
  { label: 'import "https"', regex: /from\s+["']https["']/ },
  { label: 'import "tls"', regex: /from\s+["']tls["']/ },
  { label: 'import "dns"', regex: /from\s+["']dns["']/ },
];

async function collectFiles(dir: string, ext: string): Promise<string[]> {
  const entries = await fs.readdir(dir, { withFileTypes: true });
  const files: string[] = [];
  for (const entry of entries) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...(await collectFiles(full, ext)));
    } else if (entry.isFile() && entry.name.endsWith(ext)) {
      files.push(full);
    }
  }
  return files;
}

test("src/ and dist/ contain zero network or subprocess APIs", async () => {
  const srcFiles = await collectFiles(path.join(ROOT_DIR, "src"), ".ts");
  const distFiles = await collectFiles(path.join(ROOT_DIR, "dist"), ".mjs");
  assert.ok(srcFiles.length > 0, "Expected TypeScript files in src/");
  assert.ok(distFiles.length > 0, "Expected ESM bundles in dist/");

  for (const file of [...srcFiles, ...distFiles]) {
    const content = await fs.readFile(file, "utf8");
    const rel = path.relative(ROOT_DIR, file);
    for (const { label, regex } of FORBIDDEN_PATTERNS) {
      assert.equal(
        regex.test(content),
        false,
        `Forbidden reference '${label}' found in ${rel}`,
      );
    }
  }
});

test("package.json has zero runtime dependencies", async () => {
  const raw = await fs.readFile(path.join(ROOT_DIR, "package.json"), "utf8");
  const pkg = JSON.parse(raw) as Record<string, unknown>;
  assert.equal(pkg.dependencies, undefined, "package.json must not declare runtime dependencies");
});
