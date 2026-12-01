import path from "node:path";
import { formatAuditReport, meetsFailThreshold, parseSeverity, type AuditSummaryReport } from "./report.js";
import { auditTarget } from "./rules.js";
import { discoverAuditTargets } from "./scan.js";
import type { CliOptions, CliResult } from "../cli/runner.js";
import { resolveHomeDir } from "../config.js";

export function runAudit(opts: {
  path?: string;
  workspacePath?: string;
  homeDir: string;
  env?: NodeJS.ProcessEnv;
}): AuditSummaryReport {
  const targets = discoverAuditTargets(opts);
  const results = targets.map((t) => auditTarget(t));
  const totalFindings = results.reduce((sum, r) => sum + r.findings.length, 0);
  return {
    scannedAt: new Date().toISOString(),
    targets: results,
    totalFindings,
  };
}

export function handleAuditCli(args: string[], opts: CliOptions): CliResult {
  const pathIdx = args.indexOf("--path");
  const targetPath = pathIdx !== -1 && pathIdx + 1 < args.length ? args[pathIdx + 1] : undefined;

  const failIdx = args.indexOf("--fail-on");
  const rawFailOn = failIdx !== -1 && failIdx + 1 < args.length ? args[failIdx + 1] : undefined;
  const failOn = parseSeverity(rawFailOn);
  if (rawFailOn && !failOn) {
    return {
      exitCode: 1,
      stdout: "",
      stderr: `Invalid --fail-on severity "${rawFailOn}". Expected: critical, high, medium, low, info.\n`,
    };
  }

  const fmtIdx = args.indexOf("--format");
  const fmtVal = fmtIdx !== -1 && fmtIdx + 1 < args.length ? args[fmtIdx + 1] : undefined;
  const format: "table" | "json" | "md" | "sarif" =
    args.includes("--sarif") || fmtVal === "sarif"
      ? "sarif"
      : args.includes("--json") || fmtVal === "json"
        ? "json"
        : args.includes("--md") || fmtVal === "md"
          ? "md"
          : "table";

  const env = opts.env ?? process.env;
  const homeDir = opts.homeDir ?? resolveHomeDir(env);
  const wsIdx = args.indexOf("--workspace");
  const wsArg = wsIdx !== -1 && wsIdx + 1 < args.length ? args[wsIdx + 1] : undefined;
  const workspacePath = wsArg ? path.resolve(wsArg) : opts.cwd ? path.resolve(opts.cwd) : process.cwd();

  const report = runAudit({ path: targetPath, workspacePath, homeDir, env });
  const useColor = format === "table" && Boolean(process.stdout.isTTY);
  const stdout = formatAuditReport(report, format, useColor, targetPath ? path.resolve(targetPath) : workspacePath);
  const failed = meetsFailThreshold(report, failOn);

  return { exitCode: failed ? 2 : 0, stdout, stderr: "" };
}
