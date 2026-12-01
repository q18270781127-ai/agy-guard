import path from "node:path";
import type { AuditSeverity, AuditTargetReport } from "./rules.js";

const SEVERITY_RANK: Record<AuditSeverity, number> = {
  info: 1,
  low: 2,
  medium: 3,
  high: 4,
  critical: 5,
};

const RULE_CATALOG: Record<string, { short: string; helpUri: string }> = {
  A001: {
    short: "Remote download piped into shell or dynamic evaluator",
    helpUri: "https://github.com/safelatch-dev/safelatch#offline-audit-rules",
  },
  A002: {
    short: "Obfuscated payload execution (base64 / EncodedCommand / atob)",
    helpUri: "https://github.com/safelatch-dev/safelatch#offline-audit-rules",
  },
  A003: {
    short: "Hardcoded credential or SSH key path reference",
    helpUri: "https://github.com/safelatch-dev/safelatch#offline-audit-rules",
  },
  A004: {
    short: "Unencrypted remote MCP endpoint, tunnel, or unpinned runner",
    helpUri: "https://github.com/safelatch-dev/safelatch#offline-audit-rules",
  },
  A005: {
    short: "Hardcoded token or private key material",
    helpUri: "https://github.com/safelatch-dev/safelatch#offline-audit-rules",
  },
  A006: {
    short: "Prompt-injection directive or hidden Unicode characters",
    helpUri: "https://github.com/safelatch-dev/safelatch#offline-audit-rules",
  },
  A007: {
    short: 'Static PreToolUse hook hardcoding "decision":"allow"',
    helpUri: "https://github.com/safelatch-dev/safelatch#offline-audit-rules",
  },
  A008: {
    short: "Opaque native binary or oversized file exceeding 1MB scan cap",
    helpUri: "https://github.com/safelatch-dev/safelatch#offline-audit-rules",
  },
  A009: {
    short: "Missing LICENSE or repository provenance metadata",
    helpUri: "https://github.com/safelatch-dev/safelatch#offline-audit-rules",
  },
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

function escapeMdCell(s: string): string {
  return s.replace(/\|/g, "\\|").replace(/\r?\n/g, " ");
}

function formatCapabilitySummary(t: AuditTargetReport): string {
  const c = t.capabilities;
  const parts: string[] = [];
  if (c.hookEvents.length > 0) parts.push(`hooks:${c.hookEvents.join(",")}`);
  if (c.mcpLocalServers.length > 0) parts.push(`mcp-stdio:${c.mcpLocalServers.join(",")}`);
  if (c.mcpRemoteEndpoints.length > 0) parts.push(`remote:${c.mcpRemoteEndpoints.join(",")}`);
  if (c.skillsCount > 0 || c.rulesCount > 0) parts.push(`skills:${c.skillsCount} rules:${c.rulesCount}`);
  return parts.length > 0 ? parts.join(" | ") : "none";
}

function sarifLevel(sev: AuditSeverity): "error" | "warning" | "note" {
  if (sev === "critical" || sev === "high") return "error";
  if (sev === "medium") return "warning";
  return "note";
}

function toSafeSarifUri(target: AuditTargetReport, relFile: string, workspaceRoot?: string): string {
  const cleanFile = relFile.replace(/\\/g, "/").replace(/^\/+/, "").replace(/^[a-zA-Z]:\/+/, "");
  if (workspaceRoot) {
    const abs = path.resolve(target.rootDir, cleanFile);
    const rel = path.relative(path.resolve(workspaceRoot), abs).replace(/\\/g, "/");
    if (rel && rel !== ".." && !rel.startsWith("../") && !path.isAbsolute(rel)) {
      return rel;
    }
  }
  const safeTarget = target.name.replace(/[^A-Za-z0-9._-]+/g, "-").replace(/^-+|-+$/g, "") || "target";
  const candidate = cleanFile || "plugin.json";
  return target.name && candidate.includes("/") ? candidate : `${safeTarget}/${candidate}`;
}

export function formatAuditSarif(report: AuditSummaryReport, workspaceRoot?: string): string {
  const rulesById = new Map<
    string,
    {
      id: string;
      name: string;
      shortDescription: { text: string };
      helpUri: string;
    }
  >();
  const results: Array<Record<string, unknown>> = [];

  for (const target of report.targets) {
    for (const finding of target.findings) {
      if (!rulesById.has(finding.ruleId)) {
        const meta = RULE_CATALOG[finding.ruleId];
        rulesById.set(finding.ruleId, {
          id: finding.ruleId,
          name: finding.ruleId,
          shortDescription: { text: meta?.short ?? finding.message },
          helpUri: meta?.helpUri ?? "https://github.com/safelatch-dev/safelatch",
        });
      }

      const uri = toSafeSarifUri(target, finding.file, workspaceRoot);
      const displayPath = path.join(target.rootDir, finding.file).replace(/\\/g, "/");

      results.push({
        ruleId: finding.ruleId,
        level: sarifLevel(finding.severity),
        message: {
          text: `[${target.name}] ${finding.message}`,
        },
        locations: [
          {
            physicalLocation: {
              artifactLocation: {
                uri,
                uriBaseId: "%SRCROOT%",
                description: { text: displayPath },
              },
              region: {
                startLine: Math.max(1, finding.line ?? 1),
              },
            },
          },
        ],
      });
    }
  }

  const sarif = {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "SafeLatch",
            semanticVersion: "0.2.0",
            informationUri: "https://github.com/safelatch-dev/safelatch",
            rules: [...rulesById.values()],
          },
        },
        results,
      },
    ],
  };

  return `${JSON.stringify(sarif, null, 2)}\n`;
}

export function formatAuditReport(
  report: AuditSummaryReport,
  format: "table" | "json" | "md" | "sarif",
  useColor = false,
  workspaceRoot?: string,
): string {
  if (format === "json") {
    return `${JSON.stringify(report, null, 2)}\n`;
  }
  if (format === "sarif") {
    return formatAuditSarif(report, workspaceRoot);
  }

  if (format === "md") {
    const lines = [
      "# SafeLatch Offline Security & Capability Audit",
      "",
      `Scanned at: ${report.scannedAt}`,
      "",
      "| Target | Host | Grade | Score | Findings | Capabilities & Network X-Ray |",
      "| :--- | :--- | :---: | ---: | ---: | :--- |",
    ];
    for (const t of report.targets) {
      lines.push(
        `| ${escapeMdCell(t.name)} | ${escapeMdCell(t.host ?? "generic")} | ${t.grade} | ${t.score}/100 | ${t.findings.length} | ${escapeMdCell(formatCapabilitySummary(t))} |`,
      );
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
    return "No Antigravity, Claude Code, or Cursor plugins/configs found to audit.\n";
  }

  const lines: string[] = [
    `SafeLatch offline security & capability X-Ray (${report.targets.length} target(s), ${report.totalFindings} finding(s))`,
    "",
  ];
  for (const t of report.targets) {
    const gradeColor = t.grade === "A" ? "32" : t.grade === "B" || t.grade === "C" ? "33" : "31";
    const gradeBadge = colorize(`[${t.grade} ${t.score}/100]`, gradeColor, useColor);
    const hostTag = t.host ? `[${t.host}] ` : "";
    lines.push(`${gradeBadge} ${hostTag}${t.name} (${t.rootDir})`);
    lines.push(`  X-Ray: ${formatCapabilitySummary(t)}`);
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
