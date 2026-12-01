import fs from "node:fs";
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
  const targetPath = pathIdx !== -1 ? args[pathIdx + 1] : undefined;
  if (pathIdx !== -1 && (!targetPath?.trim() || targetPath.startsWith("--"))) {
    return { exitCode: 1, stdout: "", stderr: "Missing audit file or directory after --path.\n" };
  }

  const failIdx = args.indexOf("--fail-on");
  const rawFailOn = failIdx !== -1 && failIdx + 1 < args.length ? args[failIdx + 1] : undefined;
  const failOn = parseSeverity(rawFailOn);
  if (failIdx !== -1 && !failOn && rawFailOn !== "none") {
    return {
      exitCode: 1,
      stdout: "",
      stderr: `Invalid --fail-on severity "${rawFailOn}". Expected: critical, high, medium, low, info, none.\n`,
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
  const wsArg = wsIdx === -1 ? undefined : args[wsIdx + 1];
  if (wsIdx !== -1 && (!wsArg?.trim() || wsArg.startsWith("--"))) {
    return { exitCode: 1, stdout: "", stderr: "Missing workspace directory after --workspace.\n" };
  }
  const workspacePath = path.resolve(opts.cwd ?? process.cwd(), wsArg ?? ".");

  try {
    const outputs: Array<{ format: "sarif" | "md"; file: string }> = [];
    for (const [flag, outFormat] of [["--out-sarif", "sarif"], ["--out-md", "md"]] as const) {
      const index = args.indexOf(flag);
      if (index === -1) continue;
      const file = args[index + 1];
      if (!file?.trim() || file.startsWith("--")) throw new Error(`Missing output file after ${flag}.`);
      outputs.push({ format: outFormat, file: path.resolve(opts.cwd ?? process.cwd(), file) });
    }

    const explicitPath = targetPath === undefined ? undefined : path.resolve(opts.cwd ?? process.cwd(), targetPath);
    const report = runAudit({ path: explicitPath, workspacePath, homeDir, env });
    for (const output of outputs) {
      fs.writeFileSync(output.file, formatAuditReport(report, output.format, false, workspacePath), { flag: "wx" });
    }
    const useColor = format === "table" && Boolean(process.stdout.isTTY);
    const stdout = formatAuditReport(report, format, useColor, workspacePath);
    return { exitCode: meetsFailThreshold(report, failOn) ? 2 : 0, stdout, stderr: "" };
  } catch (error) {
    return { exitCode: 1, stdout: "", stderr: `${error instanceof Error ? error.message : String(error)}\n` };
  }
}
