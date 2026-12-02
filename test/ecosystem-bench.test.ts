import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import test from "node:test";

test("offline ecosystem benchmark matches every labeled static fixture and redacts endpoints", () => {
  const result = spawnSync(process.execPath, ["scripts/ecosystem-bench.mjs"], { encoding: "utf8" });
  assert.equal(result.status, 0, result.stderr || result.stdout);
  const report = JSON.parse(result.stdout);
  assert.equal(report.fixtures, 36);
  assert.equal(report.benign, 12);
  assert.equal(report.risky, 24);
  assert.equal(report.httpsFalsePositives, 0);
  for (const rule of Object.values(report.rules) as Array<{ tp: number; fp: number; fn: number }>) {
    assert.ok(rule.tp > 0);
    assert.equal(rule.fp, 0);
    assert.equal(rule.fn, 0);
  }
});
