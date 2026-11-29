import type { AuditSeverity, AuditTargetReport } from "./rules.js";

const SEVERITY_RANK: Record<AuditSeverity, number> = {
  info: 1,
  low: 2,
  medium: 3,
  high: 4,
  critical: 5,
};

export interface AuditSummaryReport {
  scannedAt: string;
  targets: AuditTargetReport[];
  totalFindings: number;
}

export function parseSeverity(raw: string | undefined): AuditSeverity | undefined {
  if (!raw) return undefined;
  const lower = raw.toLowerCase();
  if (lower === "info" || lower === "low" || lower === "medium" || lower === "high" || lower === "critical") {
    return lower;
  }
  return undefined;
}

export function meetsFailThreshold(report: AuditSummaryReport, failOn?: AuditSeverity): boolean {
  if (!failOn) return false;
  const minRank = SEVERITY_RANK[failOn];
  for (const t of report.targets) {
    for (const f of t.findings) {
      if (SEVERITY_RANK[f.severity] >= minRank) {
        return true;
      }
    }
  }
  return false;
}

function colorize(text: string, code: string, useColor: boolean): string {
  return useColor ? `\x1b[${code}m${text}\x1b[0m` : text;
}

export function formatAuditReport(
  report: AuditSummaryReport,
  format: "table" | "json" | "md",
  useColor = false,
): string {
  if (format === "json") {
    return `${JSON.stringify(report, null, 2)}\n`;
  }

  if (format === "md") {
    const lines = [
      "# agy-guard Offline Security Audit",
      "",
      `Scanned at: ${report.scannedAt}`,
      "",
      "| Target | Grade | Score | Findings |",
      "| :--- | :---: | ---: | ---: |",
    ];
    for (const t of report.targets) {
      lines.push(`| ${t.name} | ${t.grade} | ${t.score}/100 | ${t.findings.length} |`);
    }
    for (const t of report.targets) {
      if (t.findings.length === 0) continue;
      lines.push("", `## ${t.name} (${t.grade}, ${t.score}/100)`);
      for (const f of t.findings) {
        lines.push(`- **[${f.severity.toUpperCase()}] ${f.ruleId}** (${f.file}): ${f.message}`);
      }
    }
    return `${lines.join("\n")}\n`;
  }

  if (report.targets.length === 0) {
    return "No Antigravity plugins or configs found to audit.\n";
  }

  const lines: string[] = [
    `agy-guard offline audit (${report.targets.length} target(s), ${report.totalFindings} finding(s))`,
    "",
  ];
  for (const t of report.targets) {
    const gradeColor = t.grade === "A" ? "32" : t.grade === "B" || t.grade === "C" ? "33" : "31";
    const gradeBadge = colorize(`[${t.grade} ${t.score}/100]`, gradeColor, useColor);
    lines.push(`${gradeBadge} ${t.name} (${t.rootDir})`);
    if (t.findings.length === 0) {
      lines.push("  - Clean (0 findings)");
    } else {
      for (const f of t.findings) {
        const sevCode = f.severity === "critical" || f.severity === "high" ? "31" : f.severity === "medium" ? "33" : "36";
        const sevLabel = colorize(f.severity.toUpperCase(), sevCode, useColor);
        lines.push(`  - ${sevLabel} ${f.ruleId} (${f.file}): ${f.message}`);
      }
    }
  }
  return `${lines.join("\n")}\n`;
}
