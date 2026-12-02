import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { performance } from "node:perf_hooks";
import { build } from "esbuild";

const root = fileURLToPath(new URL("../", import.meta.url));
const fixtureRoot = path.join(root, "test", "fixtures", "ecosystem");
const cases = JSON.parse(fs.readFileSync(path.join(fixtureRoot, "cases.json"), "utf8"));
const tempRoot = fs.mkdtempSync(path.join(os.tmpdir(), "safelatch-ecosystem-"));

try {
  const bundle = await build({
    stdin: {
      contents: 'export { runAudit } from "./src/audit/index.ts"; export { formatAuditReport } from "./src/audit/report.ts";',
      resolveDir: root,
    },
    platform: "node", bundle: true, format: "esm", write: false,
  });
  const encoded = Buffer.from(bundle.outputFiles[0].contents).toString("base64");
  const { runAudit, formatAuditReport } = await import("data:text/javascript;base64," + encoded);
  const rules = Object.fromEntries(Array.from({ length: 9 }, (_, index) => [
    "A00" + String(index + 1), { tp: 0, fp: 0, fn: 0 },
  ]));
  const latencies = [];
  const results = [];

  for (const fixture of cases) {
    const target = path.join(tempRoot, fixture.id);
    fs.cpSync(path.join(fixtureRoot, fixture.id), target, { recursive: true });
    if (fixture.materialize) {
      const { name, size, hex } = fixture.materialize;
      fs.writeFileSync(path.join(target, name), size ? Buffer.alloc(size, 32) : Buffer.from(hex, "hex"));
    }
    const start = performance.now();
    const report = runAudit({ path: target, workspacePath: target, homeDir: tempRoot, env: {} });
    latencies.push(performance.now() - start);
    const observed = [...new Set(report.targets.flatMap((item) => item.findings.map((finding) => finding.ruleId)))].sort();
    for (const [rule, counts] of Object.entries(rules)) {
      const expected = fixture.expected.includes(rule);
      const found = observed.includes(rule);
      if (expected && found) counts.tp++;
      else if (found) counts.fp++;
      else if (expected) counts.fn++;
    }
    const credentialRedacted = !fixture.redact || ["table", "md", "json", "sarif"].every((format) => {
      const output = formatAuditReport(report, format, false, target);
      return !fixture.redact.some((value) => output.includes(value)) &&
        (format === "sarif" || output.includes("?[redacted]"));
    });
    results.push({ id: fixture.id, host: fixture.host, expected: fixture.expected, observed, credentialRedacted });
  }

  latencies.sort((left, right) => left - right);
  const percentile = (fraction) => latencies[Math.ceil(latencies.length * fraction) - 1];
  const httpsCases = cases.filter((item) => item.https);
  const httpsFalsePositives = httpsCases.filter((item) => results.find((result) => result.id === item.id).observed.includes("A004")).length;
  const output = {
    node: process.version, platform: process.platform, arch: process.arch, fixtures: results.length,
    benign: cases.filter((item) => !item.expected.length).length,
    risky: cases.filter((item) => item.expected.length).length,
    benignHttps: httpsCases.length, httpsFalsePositives, rules,
    p50Ms: Number(percentile(0.50).toFixed(2)), p95Ms: Number(percentile(0.95).toFixed(2)),
    peakRssKiB: process.resourceUsage().maxRSS,
    results,
  };
  process.stdout.write(JSON.stringify(output, null, 2) + "\n");
  if (httpsFalsePositives || Object.values(rules).some((counts) => counts.fp || counts.fn) ||
      results.some((result) => !result.credentialRedacted)) process.exitCode = 1;
} finally {
  fs.rmSync(tempRoot, { recursive: true, force: true });
}
