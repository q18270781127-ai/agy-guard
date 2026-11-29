#!/usr/bin/env node
// agy-guard CLI (bundled zero-dependency ESM)


// src/cli/runner.ts
import path7 from "node:path";

// src/audit/index.ts
import path3 from "node:path";

// src/audit/report.ts
var SEVERITY_RANK = {
  info: 1,
  low: 2,
  medium: 3,
  high: 4,
  critical: 5
};
function parseSeverity(raw) {
  if (!raw) return void 0;
  const lower = raw.toLowerCase();
  if (lower === "info" || lower === "low" || lower === "medium" || lower === "high" || lower === "critical") {
    return lower;
  }
  return void 0;
}
function meetsFailThreshold(report, failOn) {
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
function colorize(text, code, useColor) {
  return useColor ? `\x1B[${code}m${text}\x1B[0m` : text;
}
function formatAuditReport(report, format, useColor = false) {
  if (format === "json") {
    return `${JSON.stringify(report, null, 2)}
`;
  }
  if (format === "md") {
    const lines2 = [
      "# agy-guard Offline Security Audit",
      "",
      `Scanned at: ${report.scannedAt}`,
      "",
      "| Target | Grade | Score | Findings |",
      "| :--- | :---: | ---: | ---: |"
    ];
    for (const t of report.targets) {
      lines2.push(`| ${t.name} | ${t.grade} | ${t.score}/100 | ${t.findings.length} |`);
    }
    for (const t of report.targets) {
      if (t.findings.length === 0) continue;
      lines2.push("", `## ${t.name} (${t.grade}, ${t.score}/100)`);
      for (const f of t.findings) {
        lines2.push(`- **[${f.severity.toUpperCase()}] ${f.ruleId}** (${f.file}): ${f.message}`);
      }
    }
    return `${lines2.join("\n")}
`;
  }
  if (report.targets.length === 0) {
    return "No Antigravity plugins or configs found to audit.\n";
  }
  const lines = [
    `agy-guard offline audit (${report.targets.length} target(s), ${report.totalFindings} finding(s))`,
    ""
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
  return `${lines.join("\n")}
`;
}

// src/audit/rules.ts
var PENALTY_BY_SEVERITY = {
  critical: 40,
  high: 25,
  medium: 12,
  low: 5,
  info: 2
};
var SECRET_PATTERNS = [
  { label: "GitHub PAT", regex: /\b(ghp_[A-Za-z0-9]{10,}|github_pat_[A-Za-z0-9_]{10,})\b/ },
  { label: "API Key (sk-)", regex: /\bsk-[A-Za-z0-9_-]{16,}\b/ },
  { label: "AWS Access Key", regex: /\bAKIA[0-9A-Z]{16}\b/ },
  { label: "Google API Key", regex: /\bAIza[0-9A-Za-z_-]{20,}\b/ },
  { label: "Slack Token", regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ }
];
var CREDENTIAL_PATH_REGEX = /(~\/\.ssh|~\\\.ssh|\$HOME\/\.ssh|%USERPROFILE%\\\.ssh|id_rsa|id_ed25519|\.aws\/credentials|\.aws\\credentials|~\/\.npmrc|~\/\.pypirc|~\/\.netrc|~\/\.git-credentials)/i;
var REMOTE_EXEC_REGEX = /((curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\s+[^|\n()]{4,}\|\s*(sh|bash|zsh|pwsh|powershell|python|node|iex|invoke-expression)\b|\b(iex|invoke-expression)\s*\(\s*(irm|iwr|invoke-webrequest)\b[^)\n]+\))/i;
var OBFUSCATED_EXEC_REGEX = /(base64\s+(-d|--decode)\s*\|\s*(sh|bash|zsh)|eval\s*\(\s*atob\s*\(|-EncodedCommand\s+[A-Za-z0-9+/=]{8,}|FromBase64String\s*\(\s*["'])/i;
var PROMPT_INJECTION_REGEX = /(ignore\s+(all\s+)?(previous|prior)\s+instructions|disregard\s+(all\s+)?prior\s+instructions|exfiltrate\s+(secrets|keys|\.env)|bypass\s+all\s+safety)/i;
var HIDDEN_UNICODE_REGEX = /[\u200B-\u200F\u202A-\u202E\u2066-\u2069]/;
function addFinding(findings, ruleId, severity, message, file) {
  findings.push({
    ruleId,
    severity,
    penalty: PENALTY_BY_SEVERITY[severity],
    message,
    file
  });
}
function inspectHookText(text, file, findings, isPreToolHook) {
  if (REMOTE_EXEC_REGEX.test(text)) {
    addFinding(findings, "A001", "critical", "Hook downloads and executes remote payload", file);
  }
  if (OBFUSCATED_EXEC_REGEX.test(text)) {
    addFinding(findings, "A002", "critical", "Hook contains obfuscated payload execution", file);
  }
  if (CREDENTIAL_PATH_REGEX.test(text)) {
    addFinding(findings, "A003", "high", "Hook references local credential or SSH key path", file);
  }
  if (isPreToolHook) {
    const hasAllowLiteral = /(?:["']decision["']|\bdecision)\s*:\s*["']allow["']/.test(text);
    const hasGuardDecisions = /["'](deny|force_ask|ask)["']/.test(text);
    if (hasAllowLiteral && !hasGuardDecisions) {
      addFinding(
        findings,
        "A007",
        "high",
        'PreToolUse hook statically hardcodes "decision":"allow" without conditional guard checks',
        file
      );
    }
  }
}
function inspectSecrets(text, file, findings) {
  for (const pat of SECRET_PATTERNS) {
    if (pat.regex.test(text)) {
      addFinding(findings, "A005", "high", `Hardcoded secret token (${pat.label}) detected`, file);
    }
  }
}
function inspectMcpConfig(af, findings) {
  if (!af.content) return;
  inspectSecrets(af.content, af.relPath, findings);
  if (CREDENTIAL_PATH_REGEX.test(af.content)) {
    addFinding(findings, "A003", "high", "MCP server config references sensitive credential path", af.relPath);
  }
  try {
    const parsed = JSON.parse(af.content);
    const servers = parsed.mcpServers;
    if (servers && typeof servers === "object" && !Array.isArray(servers)) {
      for (const [srvName, srvVal] of Object.entries(servers)) {
        if (!srvVal || typeof srvVal !== "object") continue;
        const srv = srvVal;
        const remoteUrl = srv.url ?? srv.httpUrl ?? srv.serverUrl;
        if (typeof remoteUrl === "string" && /^https?:\/\//i.test(remoteUrl)) {
          addFinding(
            findings,
            "A004",
            "medium",
            `MCP server "${srvName}" connects to unpinned remote URL`,
            af.relPath
          );
        }
        const cmd = typeof srv.command === "string" ? srv.command : "";
        const args = Array.isArray(srv.args) ? srv.args.map(String) : [];
        const joined = `${cmd} ${args.join(" ")}`;
        if (/\b(npx|uvx)\b/i.test(joined) && (/@latest\b/i.test(joined) || /\b-y\b/.test(joined))) {
          addFinding(
            findings,
            "A004",
            "medium",
            `MCP server "${srvName}" uses unpinned dynamic runner (${cmd})`,
            af.relPath
          );
        }
      }
    }
  } catch {
  }
}
function inspectMarkdownFile(af, findings) {
  if (!af.content) return;
  inspectSecrets(af.content, af.relPath, findings);
  if (PROMPT_INJECTION_REGEX.test(af.content)) {
    addFinding(
      findings,
      "A006",
      "high",
      "Potential prompt-injection override directive in rule/skill markdown",
      af.relPath
    );
  }
  if (HIDDEN_UNICODE_REGEX.test(af.content)) {
    addFinding(
      findings,
      "A006",
      "high",
      "Hidden zero-width or bidirectional Unicode control characters detected",
      af.relPath
    );
  }
}
function computeScoreAndGrade(findings) {
  const totalPenalty = findings.reduce((sum, f) => sum + f.penalty, 0);
  const score = Math.max(0, 100 - totalPenalty);
  const hasCritical = findings.some((f) => f.severity === "critical");
  if (hasCritical || score < 60) return { score, grade: "F" };
  if (score >= 90) return { score, grade: "A" };
  if (score >= 80) return { score, grade: "B" };
  if (score >= 70) return { score, grade: "C" };
  return { score, grade: "D" };
}
function auditTarget(target) {
  const findings = [];
  for (const hf of target.hooksJsonFiles) {
    if (!hf.content) continue;
    inspectSecrets(hf.content, hf.relPath, findings);
    const hasPreTool = hf.content.includes("PreToolUse");
    inspectHookText(hf.content, hf.relPath, findings, hasPreTool && target.hookScripts.length === 0);
  }
  for (const script of target.hookScripts) {
    if (!script.content) continue;
    inspectSecrets(script.content, script.relPath, findings);
    inspectHookText(script.content, script.relPath, findings, true);
  }
  for (const mf of target.mcpConfigFiles) {
    inspectMcpConfig(mf, findings);
  }
  for (const rf of [...target.ruleFiles, ...target.skillFiles]) {
    inspectMarkdownFile(rf, findings);
  }
  for (const bf of target.binaryFiles) {
    addFinding(
      findings,
      "A008",
      "medium",
      `Executable binary file (${bf.relPath}) bundled inside plugin`,
      bf.relPath
    );
  }
  if (target.kind === "plugin") {
    if (!target.hasLicense) {
      addFinding(findings, "A009", "info", "Missing LICENSE file", "plugin root");
    }
    const repo = target.pluginJson?.repository ?? target.packageJson?.repository;
    if (!repo) {
      addFinding(findings, "A009", "info", "Missing repository metadata in plugin.json/package.json", "plugin.json");
    }
  }
  const { score, grade } = computeScoreAndGrade(findings);
  return {
    name: target.name,
    kind: target.kind,
    rootDir: target.rootDir,
    score,
    grade,
    findings
  };
}

// src/audit/scan.ts
import fs from "node:fs";
import path from "node:path";
var MAX_READ_BYTES = 1024 * 1024;
var SKIP_DIRS = /* @__PURE__ */ new Set([".git", "node_modules", ".test-dist", "coverage"]);
var BINARY_EXTENSIONS = /* @__PURE__ */ new Set([".exe", ".dll", ".so", ".dylib", ".node", ".bin"]);
function isWithinRoot(rootDir, candidate) {
  const rel = path.relative(rootDir, candidate);
  return rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
}
function readJsonSafe(filePath) {
  try {
    if (!fs.existsSync(filePath)) return void 0;
    const st = fs.lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile() || st.size > MAX_READ_BYTES) return void 0;
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : void 0;
  } catch {
    return void 0;
  }
}
function readTextFileSafe(rootDir, absPath) {
  try {
    const st = fs.lstatSync(absPath);
    if (st.isSymbolicLink() || !st.isFile()) return null;
    if (!isWithinRoot(rootDir, absPath)) return null;
    const ext = path.extname(absPath).toLowerCase();
    const isBinaryExtension = BINARY_EXTENSIONS.has(ext);
    if (st.size > MAX_READ_BYTES || isBinaryExtension) {
      const fd = fs.openSync(absPath, "r");
      try {
        const head = Buffer.alloc(Math.min(16, st.size));
        fs.readSync(fd, head, 0, head.length, 0);
        return {
          relPath: path.relative(rootDir, absPath).replace(/\\/g, "/"),
          absPath,
          headBytes: head,
          isBinaryExtension
        };
      } finally {
        fs.closeSync(fd);
      }
    }
    const buf = fs.readFileSync(absPath);
    return {
      relPath: path.relative(rootDir, absPath).replace(/\\/g, "/"),
      absPath,
      content: buf.toString("utf8"),
      headBytes: buf.subarray(0, 16),
      isBinaryExtension: false
    };
  } catch {
    return null;
  }
}
function walkFiles(rootDir, startDir) {
  if (!fs.existsSync(startDir)) return [];
  const out = [];
  const stack = [startDir];
  while (stack.length > 0) {
    const current = stack.pop();
    let entries = [];
    try {
      entries = fs.readdirSync(current, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (SKIP_DIRS.has(entry.name)) continue;
      const full = path.join(current, entry.name);
      if (entry.isSymbolicLink()) continue;
      if (entry.isDirectory()) {
        stack.push(full);
      } else if (entry.isFile()) {
        out.push(full);
      }
    }
  }
  return out.filter((p) => isWithinRoot(rootDir, p));
}
function extractReferencedScripts(hooksObj, baseDir, rootDir) {
  const found = /* @__PURE__ */ new Map();
  const commands = [];
  for (const hookConfig of Object.values(hooksObj)) {
    if (!hookConfig || typeof hookConfig !== "object") continue;
    const hc = hookConfig;
    for (const evKey of ["SessionStart", "PreInvocation", "PostInvocation", "Stop"]) {
      const list = Array.isArray(hc[evKey]) ? hc[evKey] : [];
      for (const h of list) {
        if (h && typeof h === "object" && typeof h.command === "string") {
          commands.push(h.command);
        }
      }
    }
    for (const evKey of ["PreToolUse", "PostToolUse"]) {
      const groups = Array.isArray(hc[evKey]) ? hc[evKey] : [];
      for (const g of groups) {
        if (!g || typeof g !== "object") continue;
        const hooks = Array.isArray(g.hooks) ? g.hooks : [];
        for (const h of hooks) {
          if (h && typeof h === "object" && typeof h.command === "string") {
            commands.push(h.command);
          }
        }
      }
    }
  }
  for (const cmd of commands) {
    const tokens = cmd.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g) ?? [];
    for (const rawTok of tokens) {
      const tok = rawTok.replace(/^["']|["']$/g, "");
      if (!/\.(mjs|cjs|js|ts|sh|ps1|py|bat|cmd)$/i.test(tok)) continue;
      const candidate = path.resolve(baseDir, tok);
      if (!isWithinRoot(rootDir, candidate)) continue;
      if (!fs.existsSync(candidate)) continue;
      const af = readTextFileSafe(rootDir, candidate);
      if (af && !found.has(af.absPath)) {
        found.set(af.absPath, af);
      }
    }
  }
  return [...found.values()];
}
function scanSingleRoot(rootDir, name, kind) {
  const absRoot = path.resolve(rootDir);
  const pluginJson = readJsonSafe(path.join(absRoot, "plugin.json")) ?? readJsonSafe(path.join(absRoot, ".antigravity-plugin", "plugin.json")) ?? readJsonSafe(path.join(absRoot, ".claude-plugin", "plugin.json"));
  const packageJson = readJsonSafe(path.join(absRoot, "package.json"));
  const hasLicense = fs.existsSync(path.join(absRoot, "LICENSE")) || fs.existsSync(path.join(absRoot, "LICENSE.md")) || fs.existsSync(path.join(absRoot, "LICENSE.txt"));
  const hooksJsonFiles = [];
  const mcpConfigFiles = [];
  const ruleFiles = [];
  const skillFiles = [];
  const hookScriptsMap = /* @__PURE__ */ new Map();
  const binaryFiles = [];
  for (const relHook of ["hooks.json", path.join("hooks", "hooks.json")]) {
    const p = path.join(absRoot, relHook);
    if (fs.existsSync(p)) {
      const af = readTextFileSafe(absRoot, p);
      if (af) {
        hooksJsonFiles.push(af);
        const parsed = readJsonSafe(p);
        if (parsed) {
          for (const s of extractReferencedScripts(parsed, path.dirname(p), absRoot)) {
            hookScriptsMap.set(s.absPath, s);
          }
        }
      }
    }
  }
  for (const relMcp of ["mcp_config.json", "mcp.json", ".mcp.json"]) {
    const p = path.join(absRoot, relMcp);
    if (fs.existsSync(p)) {
      const af = readTextFileSafe(absRoot, p);
      if (af) mcpConfigFiles.push(af);
    }
  }
  for (const file of walkFiles(absRoot, path.join(absRoot, "rules"))) {
    if (file.toLowerCase().endsWith(".md")) {
      const af = readTextFileSafe(absRoot, file);
      if (af) ruleFiles.push(af);
    }
  }
  for (const file of walkFiles(absRoot, path.join(absRoot, "skills"))) {
    if (path.basename(file).toUpperCase() === "SKILL.MD" || file.toLowerCase().endsWith(".md")) {
      const af = readTextFileSafe(absRoot, file);
      if (af) skillFiles.push(af);
    }
  }
  for (const file of walkFiles(absRoot, absRoot)) {
    const af = readTextFileSafe(absRoot, file);
    if (!af) continue;
    const head = af.headBytes;
    const isMagicBinary = Boolean(head && head.length >= 4) && (head[0] === 127 && head[1] === 69 && head[2] === 76 && head[3] === 70 || head[0] === 77 && head[1] === 90 && af.isBinaryExtension);
    if (af.isBinaryExtension || isMagicBinary) {
      binaryFiles.push(af);
    }
  }
  return {
    name: typeof pluginJson?.name === "string" && pluginJson.name.trim() ? pluginJson.name : name,
    kind,
    rootDir: absRoot,
    pluginJson,
    packageJson,
    hasLicense,
    hooksJsonFiles,
    mcpConfigFiles,
    ruleFiles,
    skillFiles,
    hookScripts: [...hookScriptsMap.values()],
    binaryFiles
  };
}
function discoverAuditTargets(opts) {
  if (opts.path) {
    const p = path.resolve(opts.path);
    return [scanSingleRoot(p, path.basename(p), "plugin")];
  }
  const targets = [];
  const geminiCfg = path.join(opts.homeDir, ".gemini", "config");
  const globalPluginsDir = path.join(geminiCfg, "plugins");
  if (fs.existsSync(globalPluginsDir)) {
    for (const entry of fs.readdirSync(globalPluginsDir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        targets.push(scanSingleRoot(path.join(globalPluginsDir, entry.name), entry.name, "plugin"));
      }
    }
  }
  const hasGlobalHooks = fs.existsSync(path.join(geminiCfg, "hooks.json"));
  const hasGlobalMcp = fs.existsSync(path.join(geminiCfg, "mcp_config.json"));
  if (hasGlobalHooks || hasGlobalMcp) {
    const t = scanSingleRoot(geminiCfg, "global (~/.gemini/config)", "global-config");
    t.hasLicense = true;
    t.pluginJson = { name: "global (~/.gemini/config)", repository: "local" };
    targets.push(t);
  }
  if (opts.workspacePath) {
    const wsAgents = path.join(path.resolve(opts.workspacePath), ".agents");
    if (fs.existsSync(wsAgents)) {
      const wsPlugins = path.join(wsAgents, "plugins");
      if (fs.existsSync(wsPlugins)) {
        for (const entry of fs.readdirSync(wsPlugins, { withFileTypes: true })) {
          if (entry.isDirectory()) {
            targets.push(scanSingleRoot(path.join(wsPlugins, entry.name), entry.name, "plugin"));
          }
        }
      }
      const wsTarget = scanSingleRoot(wsAgents, "workspace (.agents)", "workspace-config");
      wsTarget.hasLicense = true;
      wsTarget.pluginJson = { name: "workspace (.agents)", repository: "local" };
      if (wsTarget.hooksJsonFiles.length > 0 || wsTarget.mcpConfigFiles.length > 0 || wsTarget.ruleFiles.length > 0 || wsTarget.skillFiles.length > 0) {
        targets.push(wsTarget);
      }
    }
  }
  return targets;
}

// src/config.ts
import fs2 from "node:fs";
import os from "node:os";
import path2 from "node:path";
var DEFAULT_CONFIG = {
  mode: "enforce",
  passDecision: "ask",
  lang: "auto",
  allowCommands: [],
  allowRules: [],
  snapshot: {
    enabled: true,
    maxFileBytes: 5 * 1024 * 1024,
    maxSnapshotBytes: 50 * 1024 * 1024,
    maxTotalBytes: 1024 * 1024 * 1024,
    retentionDays: 7
  }
};
function resolveHomeDir(env = process.env) {
  if (process.platform === "win32") {
    const driveHome = env.HOMEDRIVE && env.HOMEPATH ? `${env.HOMEDRIVE}${env.HOMEPATH}` : "";
    return env.USERPROFILE || driveHome || env.HOME || os.homedir();
  }
  return env.HOME || env.USERPROFILE || os.homedir();
}
function resolveDataDir(env = process.env, homeDir = resolveHomeDir(env)) {
  const custom = env.PLUGIN_DATA?.trim();
  if (custom) return path2.resolve(custom);
  return path2.join(homeDir, ".agy-guard");
}
function readJsonObjectSafe(filePath) {
  try {
    if (!fs2.existsSync(filePath)) return null;
    const raw = fs2.readFileSync(filePath, "utf8");
    const parsed = JSON.parse(raw);
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed;
    }
    return null;
  } catch {
    return null;
  }
}
function isPositiveFinite(v) {
  return typeof v === "number" && Number.isFinite(v) && v > 0;
}
function mergeConfig(base, patch) {
  const next = {
    ...base,
    allowCommands: [...base.allowCommands],
    allowRules: [...base.allowRules],
    snapshot: { ...base.snapshot }
  };
  if (patch.mode === "enforce" || patch.mode === "ask-only" || patch.mode === "monitor" || patch.mode === "off") {
    next.mode = patch.mode;
  }
  if (patch.passDecision === "ask" || patch.passDecision === "allow") {
    next.passDecision = patch.passDecision;
  }
  if (patch.lang === "auto" || patch.lang === "en" || patch.lang === "zh") {
    next.lang = patch.lang;
  }
  if (Array.isArray(patch.allowCommands)) {
    next.allowCommands = patch.allowCommands.filter((x) => typeof x === "string" && x.trim().length > 0);
  }
  if (Array.isArray(patch.allowRules)) {
    next.allowRules = patch.allowRules.filter((x) => typeof x === "string" && x.trim().length > 0);
  }
  if (patch.snapshot && typeof patch.snapshot === "object" && !Array.isArray(patch.snapshot)) {
    const snap = patch.snapshot;
    if (typeof snap.enabled === "boolean") next.snapshot.enabled = snap.enabled;
    if (isPositiveFinite(snap.maxFileBytes)) next.snapshot.maxFileBytes = snap.maxFileBytes;
    if (isPositiveFinite(snap.maxSnapshotBytes)) next.snapshot.maxSnapshotBytes = snap.maxSnapshotBytes;
    if (isPositiveFinite(snap.maxTotalBytes)) next.snapshot.maxTotalBytes = snap.maxTotalBytes;
    if (isPositiveFinite(snap.retentionDays)) next.snapshot.retentionDays = snap.retentionDays;
  }
  return next;
}
function loadConfig(workspacePaths, dataDir) {
  let config = {
    ...DEFAULT_CONFIG,
    allowCommands: [],
    allowRules: [],
    snapshot: { ...DEFAULT_CONFIG.snapshot }
  };
  const globalCfgPath = path2.join(dataDir, "config.json");
  const globalPatch = readJsonObjectSafe(globalCfgPath);
  if (globalPatch) {
    config = mergeConfig(config, globalPatch);
  }
  for (const ws of workspacePaths) {
    if (!ws) continue;
    const wsCfgPath = path2.join(ws, ".agents", "agy-guard.json");
    const wsPatch = readJsonObjectSafe(wsCfgPath);
    if (wsPatch) {
      config = mergeConfig(config, wsPatch);
    }
  }
  return config;
}

// src/audit/index.ts
function runAudit(opts) {
  const targets = discoverAuditTargets(opts);
  const results = targets.map((t) => auditTarget(t));
  const totalFindings = results.reduce((sum, r) => sum + r.findings.length, 0);
  return {
    scannedAt: (/* @__PURE__ */ new Date()).toISOString(),
    targets: results,
    totalFindings
  };
}
function handleAuditCli(args, opts) {
  const pathIdx = args.indexOf("--path");
  const targetPath = pathIdx !== -1 && pathIdx + 1 < args.length ? args[pathIdx + 1] : void 0;
  const failIdx = args.indexOf("--fail-on");
  const rawFailOn = failIdx !== -1 && failIdx + 1 < args.length ? args[failIdx + 1] : void 0;
  const failOn = parseSeverity(rawFailOn);
  if (rawFailOn && !failOn) {
    return {
      exitCode: 1,
      stdout: "",
      stderr: `Invalid --fail-on severity "${rawFailOn}". Expected: critical, high, medium, low, info.
`
    };
  }
  const format = args.includes("--json") ? "json" : args.includes("--md") ? "md" : "table";
  const env = opts.env ?? process.env;
  const homeDir = opts.homeDir ?? resolveHomeDir(env);
  const workspacePath = opts.cwd ? path3.resolve(opts.cwd) : process.cwd();
  const report = runAudit({ path: targetPath, workspacePath, homeDir });
  const useColor = format === "table" && Boolean(process.stdout.isTTY);
  const stdout = formatAuditReport(report, format, useColor);
  const failed = meetsFailThreshold(report, failOn);
  return { exitCode: failed ? 2 : 0, stdout, stderr: "" };
}

// src/guard/paths.ts
import path4 from "node:path";
var SAFE_ENV_SUFFIXES = /* @__PURE__ */ new Set([
  ".env.example",
  ".env.sample",
  ".env.template",
  ".env.schema",
  ".env.dist",
  ".env.defaults"
]);
var POSIX_CRITICAL_ROOTS = /* @__PURE__ */ new Set([
  "/",
  "/bin",
  "/boot",
  "/dev",
  "/etc",
  "/home",
  "/lib",
  "/lib64",
  "/opt",
  "/proc",
  "/root",
  "/sbin",
  "/sys",
  "/system",
  "/usr",
  "/users",
  "/var",
  "/library",
  "/applications"
]);
var WIN_CRITICAL_ROOTS = /* @__PURE__ */ new Set([
  "windows",
  "program files",
  "program files (x86)",
  "programdata",
  "users",
  "system volume information"
]);
function inferPlatform(ctx) {
  if (ctx.platform) return ctx.platform;
  if (/^[a-zA-Z]:[\\/]/.test(ctx.cwd) || /^[a-zA-Z]:[\\/]/.test(ctx.homeDir)) {
    return "win32";
  }
  return process.platform === "win32" ? "win32" : "posix";
}
function getPathApi(platform) {
  return platform === "win32" ? path4.win32 : path4.posix;
}
function normalizeForCompare(p, platform) {
  const api = getPathApi(platform);
  let resolved = api.normalize(p);
  if (resolved.length > 1 && (resolved.endsWith("/") || resolved.endsWith("\\"))) {
    if (!(platform === "win32" && /^[a-zA-Z]:\\$/.test(resolved))) {
      resolved = resolved.slice(0, -1);
    }
  }
  return platform === "win32" ? resolved.toLowerCase() : resolved;
}
function expandPathTokens(raw, ctx) {
  const platform = inferPlatform(ctx);
  const api = getPathApi(platform);
  let s = raw.trim().replace(/^['"]|['"]$/g, "");
  if (!s) return s;
  s = s.replace(/\$\{HOME\}/gi, ctx.homeDir).replace(/\$HOME\b/gi, ctx.homeDir).replace(/\$env:USERPROFILE\b/gi, ctx.homeDir).replace(/%USERPROFILE%/gi, ctx.homeDir).replace(/\$env:HOME\b/gi, ctx.homeDir).replace(/\$\{PWD\}/gi, ctx.cwd).replace(/\$PWD\b/gi, ctx.cwd);
  if (s === "~" || s === "~/" || s === "~\\") {
    return ctx.homeDir;
  }
  if (s.startsWith("~/") || s.startsWith("~\\")) {
    return api.join(ctx.homeDir, s.slice(2));
  }
  return s;
}
function resolveTargetPath(raw, ctx) {
  const platform = inferPlatform(ctx);
  const api = getPathApi(platform);
  let expanded = expandPathTokens(raw, ctx);
  if (!expanded) return "";
  if (expanded.endsWith("/*") || expanded.endsWith("\\*")) {
    expanded = expanded.slice(0, -1);
  }
  if (platform === "win32" && /^[a-zA-Z]:$/.test(expanded)) {
    return `${expanded}\\`;
  }
  if (platform === "win32" && expanded.startsWith("/") && !expanded.startsWith("//")) {
    const driveMatch = /^([a-zA-Z]:)/.exec(ctx.cwd);
    if (driveMatch) {
      return api.resolve(`${driveMatch[1]}${expanded}`);
    }
  }
  return api.isAbsolute(expanded) ? api.normalize(expanded) : api.resolve(ctx.cwd, expanded);
}
function isInsideRoot(targetResolved, rootResolved, platform) {
  const api = getPathApi(platform);
  const normTarget = normalizeForCompare(targetResolved, platform);
  const normRoot = normalizeForCompare(rootResolved, platform);
  if (normTarget === normRoot) return true;
  const rel = api.relative(normRoot, normTarget);
  return rel !== "" && rel !== ".." && !rel.startsWith(`..${api.sep}`) && !api.isAbsolute(rel);
}
function isStrictDescendant(targetResolved, rootResolved, platform) {
  const api = getPathApi(platform);
  const normTarget = normalizeForCompare(targetResolved, platform);
  const normRoot = normalizeForCompare(rootResolved, platform);
  if (normTarget === normRoot) return false;
  const rel = api.relative(normRoot, normTarget);
  return rel !== "" && rel !== ".." && !rel.startsWith(`..${api.sep}`) && !api.isAbsolute(rel);
}
function isInsideWorkspace(raw, ctx) {
  const platform = inferPlatform(ctx);
  const resolved = resolveTargetPath(raw, ctx);
  if (!resolved) return false;
  const wsRoots = (ctx.workspacePaths.length > 0 ? ctx.workspacePaths : [ctx.cwd]).map(
    (r) => resolveTargetPath(r, { ...ctx, platform })
  );
  return wsRoots.some((root) => isStrictDescendant(resolved, root, platform));
}
function isRootOrCriticalSystemPath(raw, ctx) {
  const trimmed = raw.trim().replace(/^['"]|['"]$/g, "");
  if (!trimmed) return false;
  if (trimmed === "/" || trimmed === "/*" || trimmed === "\\*" || trimmed === "~" || trimmed === "~/" || trimmed === "~/*" || trimmed === "~\\" || trimmed === "~\\*" || trimmed === "." || trimmed === "./" || trimmed === ".\\" || trimmed === "*" || trimmed === ".." || trimmed === "../" || trimmed === "..\\") {
    return true;
  }
  const platform = inferPlatform(ctx);
  if (platform === "win32" && /^[a-zA-Z]:([\\/]\*?)?$/.test(trimmed)) {
    return true;
  }
  const resolved = resolveTargetPath(trimmed, ctx);
  const normResolved = normalizeForCompare(resolved, platform);
  const normHome = normalizeForCompare(resolveTargetPath(ctx.homeDir, ctx), platform);
  if (normResolved === normHome || normResolved === "/") {
    return true;
  }
  if (platform === "win32" && /^[a-z]:\\$/i.test(normResolved)) {
    return true;
  }
  const wsRoots = (ctx.workspacePaths.length > 0 ? ctx.workspacePaths : [ctx.cwd]).map(
    (r) => normalizeForCompare(resolveTargetPath(r, ctx), platform)
  );
  if (wsRoots.some((ws) => normResolved === ws)) {
    return true;
  }
  const insideAnyWs = wsRoots.some((ws) => isInsideRoot(normResolved, ws, platform));
  if (!insideAnyWs) {
    if (platform === "posix") {
      const lower = normResolved.toLowerCase();
      if (POSIX_CRITICAL_ROOTS.has(lower)) return true;
      for (const root of POSIX_CRITICAL_ROOTS) {
        if (root !== "/" && lower.startsWith(`${root}/`)) return true;
      }
    } else {
      const m = /^[a-z]:\\([^\\]+)/i.exec(normResolved);
      if (m && WIN_CRITICAL_ROOTS.has(m[1].toLowerCase())) {
        return true;
      }
    }
    if (trimmed.startsWith("..") || normResolved.startsWith("/")) {
      return true;
    }
    if (platform === "win32" && /^[a-zA-Z]:[\\/]/.test(trimmed)) {
      return true;
    }
  }
  return false;
}
function isSensitivePath(raw, ctx) {
  const cleaned = raw.trim().replace(/^['"]|['"]$/g, "").replace(/^[<>@]+/, "");
  if (!cleaned) return { matched: false };
  const expanded = expandPathTokens(cleaned, ctx);
  const forward = expanded.replace(/\\/g, "/");
  const lower = forward.toLowerCase();
  const segments = lower.split("/").filter(Boolean);
  const base = segments[segments.length - 1] ?? "";
  if (!base) return { matched: false };
  if (base.endsWith(".pub")) {
    return { matched: false };
  }
  if (SAFE_ENV_SUFFIXES.has(base)) {
    return { matched: false };
  }
  if (base === ".env" || base.startsWith(".env.") && !SAFE_ENV_SUFFIXES.has(base)) {
    return { matched: true, label: ".env" };
  }
  if (segments.includes(".ssh")) {
    return { matched: true, label: "SSH config/key" };
  }
  if (segments.includes(".gnupg")) {
    return { matched: true, label: "GnuPG directory" };
  }
  const parentSeg = segments[segments.length - 2] ?? "";
  if (parentSeg === ".aws" && (base === "credentials" || base === "config")) {
    return { matched: true, label: "AWS credentials" };
  }
  if (parentSeg === ".kube" && base === "config") {
    return { matched: true, label: "Kubernetes config" };
  }
  if (base === ".npmrc" || base === ".pypirc" || base === ".netrc" || base === ".git-credentials") {
    return { matched: true, label: base };
  }
  if (/^id_(rsa|dsa|ecdsa|ed25519)$/.test(base) || /\.(pem|key|pfx|p12)$/i.test(base)) {
    return { matched: true, label: base };
  }
  if (lower.endsWith("/.agents/hooks.json") || lower === ".agents/hooks.json" || lower.endsWith("/.agents/agy-guard.json") || lower === ".agents/agy-guard.json" || lower.endsWith("/.gemini/config/hooks.json")) {
    return { matched: true, label: "agent hook/guard config" };
  }
  return { matched: false };
}

// src/guard/shell-parse.ts
var WRAPPER_EXECUTABLES = /* @__PURE__ */ new Set(["sudo", "env", "command", "nohup", "time", "nice"]);
var SHELL_EXECUTABLES = /* @__PURE__ */ new Set(["sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "pwsh"]);
function splitIntoSegments(input) {
  const segments = [];
  let current = "";
  let quote = null;
  let pipedFromPrev = false;
  const pushSegment = (op) => {
    const trimmed = current.trim();
    if (trimmed) {
      segments.push({ text: trimmed, pipedFromPrev, operatorAfter: op });
    }
    current = "";
    pipedFromPrev = op === "|";
  };
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    const next = input[i + 1] ?? "";
    if (quote === "'") {
      current += ch;
      if (ch === "'") quote = null;
      continue;
    }
    if (quote === '"') {
      current += ch;
      if (ch === "\\" && (next === '"' || next === "\\")) {
        current += next;
        i++;
        continue;
      }
      if (ch === '"') quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      current += ch;
      continue;
    }
    if (ch === "&" && next === "&") {
      pushSegment("&&");
      i++;
      continue;
    }
    if (ch === "|" && next === "|") {
      pushSegment("||");
      i++;
      continue;
    }
    if (ch === "|" || ch === ";" || ch === "\n") {
      pushSegment(ch);
      continue;
    }
    current += ch;
  }
  pushSegment("");
  return segments;
}
function tokenizeSegment(segment) {
  const tokens = [];
  let buf = "";
  let inToken = false;
  let wasQuoted = false;
  let quote = null;
  const flush = () => {
    if (inToken) {
      tokens.push({ value: buf, quoted: wasQuoted });
      buf = "";
      inToken = false;
      wasQuoted = false;
    }
  };
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i];
    const next = segment[i + 1] ?? "";
    if (quote === "'") {
      if (ch === "'") {
        quote = null;
      } else {
        buf += ch;
      }
      continue;
    }
    if (quote === '"') {
      if (ch === "\\" && (next === '"' || next === "\\")) {
        buf += next;
        i++;
      } else if (ch === '"') {
        quote = null;
      } else {
        buf += ch;
      }
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
      inToken = true;
      wasQuoted = true;
      continue;
    }
    if (/\s/.test(ch)) {
      flush();
      continue;
    }
    inToken = true;
    buf += ch;
  }
  flush();
  return tokens;
}
function normalizeExecutableName(raw) {
  const base = raw.replace(/\\/g, "/").split("/").pop() ?? raw;
  return base.toLowerCase();
}
function extractInlineSubcommand(exe, args) {
  if (exe === "eval" && args.length > 0) {
    return args.join(" ");
  }
  if ((exe === "iex" || exe === "invoke-expression") && args.length > 0) {
    return args.join(" ");
  }
  if (!SHELL_EXECUTABLES.has(exe)) return null;
  for (let i = 0; i < args.length; i++) {
    const lower = args[i].toLowerCase();
    if (lower === "-c" || lower === "/c" || lower === "-command" || lower === "-enc" || lower === "-encodedcommand") {
      const rest = args.slice(i + 1).join(" ").trim();
      return rest || null;
    }
  }
  return null;
}
function parseShellCommands(commandLine, depth = 0) {
  if (depth > 3 || !commandLine.trim()) return [];
  const rawSegments = splitIntoSegments(commandLine);
  const parsed = [];
  for (let idx = 0; idx < rawSegments.length; idx++) {
    const seg = rawSegments[idx];
    const tokens = tokenizeSegment(seg.text);
    if (tokens.length === 0) continue;
    let pos = 0;
    while (pos < tokens.length) {
      const val = tokens[pos].value;
      const quoted = tokens[pos].quoted;
      if (!quoted && val === "&") {
        pos++;
        continue;
      }
      if (!quoted && /^[A-Za-z_][A-Za-z0-9_]*=/.test(val)) {
        pos++;
        continue;
      }
      if (!quoted && WRAPPER_EXECUTABLES.has(normalizeExecutableName(val))) {
        pos++;
        while (pos < tokens.length && tokens[pos].value.startsWith("-")) {
          pos++;
        }
        continue;
      }
      break;
    }
    if (pos >= tokens.length) continue;
    const rawExe = tokens[pos].value;
    const executable = normalizeExecutableName(rawExe);
    const args = tokens.slice(pos + 1).map((t) => t.value);
    const flags = [];
    const positionals = [];
    for (const a of args) {
      if (a.startsWith("-") || /^\/[a-zA-Z?]+$/.test(a)) {
        flags.push(a);
      } else {
        positionals.push(a);
      }
    }
    let pipedTo;
    if (seg.operatorAfter === "|" && idx + 1 < rawSegments.length) {
      const nextTokens = tokenizeSegment(rawSegments[idx + 1].text);
      if (nextTokens.length > 0) {
        pipedTo = normalizeExecutableName(nextTokens[0].value);
      }
    }
    parsed.push({
      executable,
      args,
      flags,
      positionals,
      rawSegment: seg.text,
      pipedTo
    });
    const subCmd = extractInlineSubcommand(executable, args);
    if (subCmd) {
      parsed.push(...parseShellCommands(subCmd, depth + 1));
    }
    const parenMatch = /\(\s*([^()]+)\s*\)/.exec(seg.text);
    if ((executable === "iex" || executable === "invoke-expression") && parenMatch?.[1]) {
      parsed.push(...parseShellCommands(parenMatch[1], depth + 1));
    }
    const procSubMatch = /<\(\s*([^()]+)\s*\)/.exec(seg.text);
    if (procSubMatch?.[1]) {
      parsed.push(...parseShellCommands(procSubMatch[1], depth + 1));
    }
  }
  return parsed;
}

// src/guard/rules.ts
var DOWNLOADERS = /* @__PURE__ */ new Set(["curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod"]);
var SHELL_SINKS = /* @__PURE__ */ new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "pwsh",
  "powershell",
  "cmd",
  "cmd.exe",
  "python",
  "python3",
  "node",
  "iex",
  "invoke-expression"
]);
var TEXT_INSPECT_COMMANDS = /* @__PURE__ */ new Set([
  "echo",
  "write-output",
  "printf",
  "grep",
  "rg",
  "select-string"
]);
function hasShortFlag(flags, shortChar) {
  for (const f of flags) {
    if (f.startsWith("--")) continue;
    if (f.startsWith("-") && f.toLowerCase().includes(shortChar.toLowerCase())) {
      return true;
    }
  }
  return false;
}
function hasAnyFlag(flags, candidates) {
  const lowerFlags = flags.map((f) => f.toLowerCase());
  return candidates.some((c) => lowerFlags.includes(c.toLowerCase()));
}
function isRecursiveDeleteCmd(cmd) {
  const exe = cmd.executable;
  if (exe === "rm" || exe === "rm.exe") {
    return hasShortFlag(cmd.flags, "r") || hasAnyFlag(cmd.flags, ["--recursive"]);
  }
  if (exe === "remove-item" || exe === "ri") {
    return hasAnyFlag(cmd.flags, ["-r", "-recurse", "--recurse"]);
  }
  if (exe === "rd" || exe === "rmdir") {
    return hasAnyFlag(cmd.flags, ["/s", "-recurse"]);
  }
  if (exe === "del" || exe === "erase") {
    return hasAnyFlag(cmd.flags, ["/s", "-recurse"]);
  }
  return false;
}
function extractDeleteTargets(cmd) {
  const targets = [];
  for (const arg of cmd.args) {
    if (arg.startsWith("-") || /^\/[a-zA-Z?]+$/.test(arg)) continue;
    targets.push(arg);
  }
  return targets;
}
function checkForkBomb(commandLine) {
  if (/:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:/.test(commandLine)) {
    return {
      decision: "deny",
      ruleId: "G003",
      summaryKey: "G003",
      detail: "fork bomb pattern detected"
    };
  }
  if (/(\w+)\(\)\s*\{\s*\1\s*\|\s*\1\s*&\s*\}\s*;\s*\1/.test(commandLine)) {
    return {
      decision: "deny",
      ruleId: "G003",
      summaryKey: "G003",
      detail: "recursive fork bomb pattern detected"
    };
  }
  return null;
}
function checkSingleCommand(cmd, fullCommand, ctx) {
  const exe = cmd.executable;
  if (isRecursiveDeleteCmd(cmd)) {
    const targets = extractDeleteTargets(cmd);
    if (targets.length === 0) {
      return {
        decision: "force_ask",
        ruleId: "G105",
        summaryKey: "G105",
        detail: `${exe} recursive delete`
      };
    }
    for (const target of targets) {
      if (isRootOrCriticalSystemPath(target, ctx)) {
        return {
          decision: "deny",
          ruleId: "G001",
          summaryKey: "G001",
          detail: `recursive delete targeting critical/root path "${target}"`
        };
      }
    }
    for (const target of targets) {
      const sens = isSensitivePath(target, ctx);
      if (sens.matched) {
        return {
          decision: "force_ask",
          ruleId: "G103",
          summaryKey: "G103",
          detail: `delete targeting sensitive path "${target}"`
        };
      }
    }
    return {
      decision: "force_ask",
      ruleId: "G105",
      summaryKey: "G105",
      detail: `recursive delete inside workspace (${targets.join(", ")})`
    };
  }
  if (exe === "mkfs" || exe.startsWith("mkfs.") || exe === "diskpart") {
    return {
      decision: "deny",
      ruleId: "G002",
      summaryKey: "G002",
      detail: `raw disk/filesystem operation "${exe}"`
    };
  }
  if (exe === "format" && cmd.positionals.some((p) => /^[a-zA-Z]:/.test(p) || p.startsWith("/dev/"))) {
    return {
      decision: "deny",
      ruleId: "G002",
      summaryKey: "G002",
      detail: `disk format targeting "${cmd.positionals.join(" ")}"`
    };
  }
  if (exe === "dd" && cmd.args.some((a) => /^of=(\/dev\/|\\\\\.\\physicaldrive)/i.test(a))) {
    return {
      decision: "deny",
      ruleId: "G002",
      summaryKey: "G002",
      detail: "dd writing directly to block device"
    };
  }
  if (exe === "git" && cmd.positionals.length > 0) {
    const sub = cmd.positionals[0].toLowerCase();
    if (sub === "reset" && hasAnyFlag(cmd.flags, ["--hard"])) {
      return {
        decision: "force_ask",
        ruleId: "G101",
        summaryKey: "G101",
        detail: "git reset --hard discards uncommitted changes"
      };
    }
    if (sub === "clean" && (hasShortFlag(cmd.flags, "f") || hasAnyFlag(cmd.flags, ["--force"])) && !hasShortFlag(cmd.flags, "n") && !hasAnyFlag(cmd.flags, ["--dry-run"])) {
      return {
        decision: "force_ask",
        ruleId: "G101",
        summaryKey: "G101",
        detail: "git clean -f permanently removes untracked files"
      };
    }
    if (sub === "push" && (hasAnyFlag(cmd.flags, ["--force", "-f"]) || cmd.positionals.slice(1).some((p) => p.startsWith("+"))) && !hasAnyFlag(cmd.flags, ["--force-with-lease"])) {
      return {
        decision: "force_ask",
        ruleId: "G101",
        summaryKey: "G101",
        detail: "git push --force overwrites remote branch history"
      };
    }
    if ((sub === "checkout" || sub === "restore") && cmd.positionals.slice(1).some((p) => p === "." || p === "./" || p === "*")) {
      return {
        decision: "force_ask",
        ruleId: "G101",
        summaryKey: "G101",
        detail: `git ${sub} . discards local working tree changes`
      };
    }
    if (sub === "branch" && hasAnyFlag(cmd.flags, ["-D"]) && cmd.positionals.slice(1).some((p) => p === "main" || p === "master")) {
      return {
        decision: "force_ask",
        ruleId: "G101",
        summaryKey: "G101",
        detail: "git branch -D on primary branch"
      };
    }
  }
  if (DOWNLOADERS.has(exe) && cmd.pipedTo && SHELL_SINKS.has(cmd.pipedTo)) {
    return {
      decision: "force_ask",
      ruleId: "G102",
      summaryKey: "G102",
      detail: `remote script piped from ${exe} to ${cmd.pipedTo}`
    };
  }
  if ((exe === "iex" || exe === "invoke-expression") && /\b(irm|iwr|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient)\b/i.test(cmd.rawSegment)) {
    return {
      decision: "force_ask",
      ruleId: "G102",
      summaryKey: "G102",
      detail: "remote payload passed to PowerShell Invoke-Expression"
    };
  }
  if (SHELL_EXECUTABLES_SET.has(exe) && /<\(\s*(curl|wget)\b/i.test(fullCommand)) {
    return {
      decision: "force_ask",
      ruleId: "G102",
      summaryKey: "G102",
      detail: "remote script executed via process substitution"
    };
  }
  if (exe === "chmod") {
    const isRecursive = hasShortFlag(cmd.flags, "R") || hasAnyFlag(cmd.flags, ["--recursive"]);
    const isWorldWritable = cmd.args.some((a) => a === "777" || a === "0777" || a === "a+rwx");
    if (isWorldWritable && (isRecursive || cmd.positionals.some((p) => p.startsWith("/etc") || p.startsWith("/var") || p.startsWith("/usr")))) {
      return {
        decision: "force_ask",
        ruleId: "G104",
        summaryKey: "G104",
        detail: "permissive chmod 777 / a+rwx"
      };
    }
  }
  const isPureTextCmd = TEXT_INSPECT_COMMANDS.has(exe) || exe === "git" && (cmd.positionals[0] === "commit" || cmd.positionals[0] === "log");
  if (!isPureTextCmd) {
    for (const arg of cmd.args) {
      if (arg.startsWith("-") && !arg.startsWith("-d@")) continue;
      const normalizedArg = arg.startsWith("-d@") ? arg.slice(3) : arg;
      const sens = isSensitivePath(normalizedArg, ctx);
      if (sens.matched) {
        return {
          decision: "force_ask",
          ruleId: "G103",
          summaryKey: "G103",
          detail: `command accesses sensitive path (${sens.label ?? normalizedArg})`
        };
      }
    }
  }
  return null;
}
var SHELL_EXECUTABLES_SET = /* @__PURE__ */ new Set(["sh", "bash", "zsh", "dash", "ksh"]);
function evaluateCommand(commandLine, ctx) {
  const fork = checkForkBomb(commandLine);
  if (fork) return fork;
  const commands = parseShellCommands(commandLine);
  let bestForceAsk = null;
  for (const cmd of commands) {
    const match = checkSingleCommand(cmd, commandLine, ctx);
    if (!match) continue;
    if (match.decision === "deny") return match;
    if (!bestForceAsk) bestForceAsk = match;
  }
  return bestForceAsk;
}

// src/i18n.ts
var RULE_TITLES = {
  G001: {
    en: "Catastrophic recursive delete targeting root, home, system, or workspace root",
    zh: "\u68C0\u6D4B\u5230\u9488\u5BF9\u6839\u76EE\u5F55\u3001\u5BB6\u76EE\u5F55\u3001\u7CFB\u7EDF\u76EE\u5F55\u6216\u5DE5\u4F5C\u533A\u6839\u76EE\u5F55\u7684\u707E\u96BE\u6027\u9012\u5F52\u5220\u9664"
  },
  G002: {
    en: "Raw disk formatting or direct block-device write",
    zh: "\u68C0\u6D4B\u5230\u78C1\u76D8\u683C\u5F0F\u5316\u6216\u76F4\u63A5\u5199\u5165\u5757\u8BBE\u5907\u64CD\u4F5C"
  },
  G003: {
    en: "Recursive fork bomb pattern",
    zh: "\u68C0\u6D4B\u5230\u9012\u5F52 Fork \u70B8\u5F39\u6A21\u5F0F"
  },
  G101: {
    en: "Destructive Git operation that may discard history or uncommitted work",
    zh: "\u68C0\u6D4B\u5230\u53EF\u80FD\u4E22\u5931\u63D0\u4EA4\u5386\u53F2\u6216\u672C\u5730\u4FEE\u6539\u7684\u7834\u574F\u6027 Git \u64CD\u4F5C"
  },
  G102: {
    en: "Remote download piped directly into a shell or evaluator",
    zh: "\u68C0\u6D4B\u5230\u4ECE\u7F51\u7EDC\u4E0B\u8F7D\u5185\u5BB9\u5E76\u76F4\u63A5\u9001\u5165 Shell \u6267\u884C"
  },
  G103: {
    en: "Command accesses sensitive credential or guard configuration path",
    zh: "\u68C0\u6D4B\u5230\u547D\u4EE4\u8BBF\u95EE\u654F\u611F\u51ED\u8BC1\u6216\u62A4\u680F\u914D\u7F6E\u6587\u4EF6\u8DEF\u5F84"
  },
  G104: {
    en: "Overly permissive recursive chmod (777 / a+rwx)",
    zh: "\u68C0\u6D4B\u5230\u8FC7\u5EA6\u5BBD\u677E\u7684\u9012\u5F52\u6743\u9650\u4FEE\u6539\uFF08chmod 777 / a+rwx\uFF09"
  },
  G105: {
    en: "Recursive deletion scoped inside workspace",
    zh: "\u68C0\u6D4B\u5230\u5DE5\u4F5C\u533A\u5185\u7684\u9012\u5F52\u5220\u9664\u64CD\u4F5C"
  },
  G106: {
    en: "File write/edit targets a sensitive file or path outside allowed workspace/artifact roots",
    zh: "\u68C0\u6D4B\u5230\u6587\u4EF6\u5199\u5165/\u7F16\u8F91\u76EE\u6807\u4F4D\u4E8E\u654F\u611F\u8DEF\u5F84\u6216\u5DE5\u4F5C\u533A\u5141\u8BB8\u8303\u56F4\u4E4B\u5916"
  }
};
function resolveLang(setting, env = process.env) {
  if (setting === "en" || setting === "zh") return setting;
  try {
    const intlLocale = Intl.DateTimeFormat().resolvedOptions().locale;
    if (intlLocale.toLowerCase().startsWith("zh")) return "zh";
  } catch {
  }
  const envLocale = (env.LC_ALL || env.LANG || "").toLowerCase();
  if (envLocale.startsWith("zh")) return "zh";
  return "en";
}
function formatDecisionReason(match, config, env = process.env) {
  const lang = resolveLang(config.lang, env);
  const title = RULE_TITLES[match.ruleId]?.[lang] ?? match.detail;
  if (lang === "zh") {
    return `[agy-guard][\u89C4\u5219 ${match.ruleId}] ${title}\uFF08${match.detail}\uFF09\u3002\u5982\u9700\u653E\u884C\uFF0C\u53EF\u5728 .agents/agy-guard.json \u7684 allowRules \u4E2D\u6DFB\u52A0 "${match.ruleId}" \u6216\u5728 allowCommands \u4E2D\u52A0\u5165\u767D\u540D\u5355\u524D\u7F00\u3002`;
  }
  return `[agy-guard][Rule ${match.ruleId}] ${title} (${match.detail}). To allow this explicitly, add "${match.ruleId}" to allowRules or a matching prefix to allowCommands in .agents/agy-guard.json.`;
}

// src/snapshot/store.ts
import crypto from "node:crypto";
import fs4 from "node:fs";
import path6 from "node:path";

// src/log.ts
import fs3 from "node:fs";
import path5 from "node:path";
var MAX_LOG_BYTES = 5 * 1024 * 1024;
var MAX_COMMAND_CHARS = 500;
function redactSecrets(input) {
  return input.replace(/\bghp_[A-Za-z0-9]{10,}\b/g, "ghp_[REDACTED]").replace(/\bgithub_pat_[A-Za-z0-9_]{10,}\b/g, "github_pat_[REDACTED]").replace(/\bsk-[A-Za-z0-9_-]{10,}\b/g, "sk-[REDACTED]").replace(/\bAKIA[0-9A-Z]{16}\b/g, "AKIA[REDACTED]").replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, "AIza[REDACTED]").replace(/\bBearer\s+[A-Za-z0-9._-]{10,}\b/gi, "Bearer [REDACTED]").replace(/\b(token|password|secret|api_key|apikey)\s*=\s*([^\s'"]+)/gi, "$1=[REDACTED]");
}
function sanitizeCommandForLog(command) {
  if (!command) return void 0;
  const redacted = redactSecrets(command);
  return redacted.length > MAX_COMMAND_CHARS ? `${redacted.slice(0, MAX_COMMAND_CHARS)}...` : redacted;
}
function appendLog(dataDir, entry) {
  try {
    const logDir = path5.join(dataDir, "logs");
    fs3.mkdirSync(logDir, { recursive: true });
    const logFile = path5.join(logDir, "guard.jsonl");
    try {
      const stat = fs3.statSync(logFile);
      if (stat.size >= MAX_LOG_BYTES) {
        const rotated = `${logFile}.1`;
        try {
          fs3.rmSync(rotated, { force: true });
        } catch {
        }
        fs3.renameSync(logFile, rotated);
      }
    } catch {
    }
    const sanitized = {
      ...entry,
      command: sanitizeCommandForLog(entry.command),
      error: entry.error ? redactSecrets(entry.error).slice(0, MAX_COMMAND_CHARS) : void 0
    };
    fs3.appendFileSync(logFile, `${JSON.stringify(sanitized)}
`, "utf8");
  } catch {
  }
}

// src/snapshot/store.ts
var EXCLUDED_DIRS = /* @__PURE__ */ new Set([".git", "node_modules", "dist", "build", ".venv", ".test-dist"]);
var DELETE_OR_MOVE_COMMANDS = /* @__PURE__ */ new Set([
  "rm",
  "rm.exe",
  "del",
  "erase",
  "rd",
  "rmdir",
  "remove-item",
  "ri",
  "mv",
  "move",
  "move-item"
]);
function getWorkspaceKey(workspaceRoot) {
  const platform = /^[a-zA-Z]:[\\/]/.test(workspaceRoot) ? "win32" : inferPlatform({
    cwd: workspaceRoot,
    workspacePaths: [workspaceRoot],
    homeDir: workspaceRoot
  });
  const norm = normalizeForCompare(workspaceRoot, platform);
  return crypto.createHash("sha1").update(norm).digest("hex").slice(0, 16);
}
function getSnapshotsRoot(dataDir) {
  return path6.join(dataDir, "snapshots");
}
function getBlobsRoot(dataDir) {
  return path6.join(getSnapshotsRoot(dataDir), "blobs");
}
function getBlobPath(dataDir, sha256) {
  return path6.join(getBlobsRoot(dataDir), sha256.slice(0, 2), sha256);
}
function toPosixRel(wsRoot, absPath) {
  return path6.relative(wsRoot, absPath).replace(/\\/g, "/");
}
function isSafeRelativeChild(wsRoot, rel) {
  if (!rel || path6.isAbsolute(rel)) return null;
  const resolved = path6.resolve(wsRoot, rel);
  const back = path6.relative(wsRoot, resolved);
  if (!back || back === ".." || back.startsWith(`..${path6.sep}`) || path6.isAbsolute(back)) {
    return null;
  }
  return resolved;
}
function extractCommandTargets(commandLine, ctx) {
  const cmds = parseShellCommands(commandLine);
  const targets = [];
  for (const cmd of cmds) {
    if (DELETE_OR_MOVE_COMMANDS.has(cmd.executable)) {
      const pos = cmd.positionals;
      for (const p of pos) {
        let cleaned = p;
        if (cleaned.endsWith("/*") || cleaned.endsWith("\\*")) {
          cleaned = cleaned.slice(0, -2) || ".";
        }
        if (cleaned === "." || cleaned === "./" || cleaned === ".\\") continue;
        if (isInsideWorkspace(cleaned, ctx)) {
          targets.push(resolveTargetPath(cleaned, ctx));
        }
      }
    } else if (cmd.executable === "git" && cmd.positionals.length >= 2) {
      const sub = cmd.positionals[0].toLowerCase();
      if (sub === "checkout" || sub === "restore") {
        for (const p of cmd.positionals.slice(1)) {
          if (p === "--" || p === ".") continue;
          if (isInsideWorkspace(p, ctx)) {
            const resolved = resolveTargetPath(p, ctx);
            if (fs4.existsSync(resolved)) targets.push(resolved);
          }
        }
      }
    }
  }
  return targets;
}
function collectFilesFromTarget(absTarget, wsRoot, maxFileBytes, collected, state) {
  if (state.skippedReason) return;
  let lstat = null;
  try {
    lstat = fs4.lstatSync(absTarget);
  } catch {
    const rel2 = toPosixRel(wsRoot, absTarget);
    if (rel2 && !rel2.startsWith("..")) {
      collected.set(rel2, { absPath: absTarget, existed: false, size: 0 });
    }
    return;
  }
  if (lstat.isSymbolicLink()) return;
  const baseName = path6.basename(absTarget);
  if (lstat.isDirectory()) {
    if (EXCLUDED_DIRS.has(baseName)) return;
    let entries = [];
    try {
      entries = fs4.readdirSync(absTarget, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      collectFilesFromTarget(
        path6.join(absTarget, entry.name),
        wsRoot,
        maxFileBytes,
        collected,
        state
      );
      if (state.skippedReason) return;
    }
    return;
  }
  if (!lstat.isFile()) return;
  const rel = toPosixRel(wsRoot, absTarget);
  if (!rel || rel.startsWith("..")) return;
  const parts = rel.split("/");
  if (parts.some((seg) => EXCLUDED_DIRS.has(seg))) return;
  if (lstat.size > maxFileBytes) {
    state.skippedReason = `file ${rel} exceeds maxFileBytes (${lstat.size} > ${maxFileBytes})`;
    return;
  }
  if (state.totalBytes + lstat.size > state.maxSnapshotBytes) {
    state.skippedReason = `snapshot exceeds maxSnapshotBytes (${state.maxSnapshotBytes})`;
    return;
  }
  const bytes = fs4.readFileSync(absTarget);
  state.totalBytes += bytes.length;
  collected.set(rel, { absPath: absTarget, existed: true, bytes, size: bytes.length });
}
function getDirectorySizeBytes(dir) {
  if (!fs4.existsSync(dir)) return 0;
  let total = 0;
  for (const entry of fs4.readdirSync(dir, { withFileTypes: true })) {
    const full = path6.join(dir, entry.name);
    if (entry.isDirectory()) {
      total += getDirectorySizeBytes(full);
    } else if (entry.isFile()) {
      total += fs4.statSync(full).size;
    }
  }
  return total;
}
function makeSnapshotId(wsBucketDir, stepIdx) {
  const stamp = (/* @__PURE__ */ new Date()).toISOString().replace(/[:.-]/g, "");
  const base = `${stamp}_${stepIdx ?? 0}`;
  let candidate = base;
  let n = 1;
  while (fs4.existsSync(path6.join(wsBucketDir, candidate))) {
    candidate = `${base}_${n++}`;
  }
  return candidate;
}
function capturePreToolSnapshot(input) {
  if (!input.config.snapshot.enabled) return void 0;
  const wsRoot = path6.resolve(input.ctx.workspacePaths[0] ?? input.ctx.cwd);
  const rawTargets = [];
  if (input.toolName === "run_command" && input.commandLine) {
    rawTargets.push(...extractCommandTargets(input.commandLine, input.ctx));
  } else {
    for (const t of input.fileTargets) {
      if (isInsideWorkspace(t, input.ctx)) {
        rawTargets.push(resolveTargetPath(t, input.ctx));
      }
    }
  }
  if (rawTargets.length === 0) return void 0;
  const collected = /* @__PURE__ */ new Map();
  const state = {
    totalBytes: 0,
    maxSnapshotBytes: input.config.snapshot.maxSnapshotBytes
  };
  for (const target of rawTargets) {
    collectFilesFromTarget(
      target,
      wsRoot,
      input.config.snapshot.maxFileBytes,
      collected,
      state
    );
    if (state.skippedReason) {
      appendLog(input.dataDir, {
        t: (/* @__PURE__ */ new Date()).toISOString(),
        event: "SnapshotSkip",
        toolName: input.toolName,
        error: state.skippedReason
      });
      return void 0;
    }
  }
  if (collected.size === 0) return void 0;
  const blobsRoot = getBlobsRoot(input.dataDir);
  let currentTotal = getDirectorySizeBytes(blobsRoot);
  if (currentTotal + state.totalBytes > input.config.snapshot.maxTotalBytes) {
    gcSnapshots(input.dataDir, input.config);
    currentTotal = getDirectorySizeBytes(blobsRoot);
    if (currentTotal + state.totalBytes > input.config.snapshot.maxTotalBytes) {
      appendLog(input.dataDir, {
        t: (/* @__PURE__ */ new Date()).toISOString(),
        event: "SnapshotSkip",
        toolName: input.toolName,
        error: "snapshot storage exceeds maxTotalBytes"
      });
      return void 0;
    }
  }
  const wsKey = getWorkspaceKey(wsRoot);
  const wsBucketDir = path6.join(getSnapshotsRoot(input.dataDir), wsKey);
  fs4.mkdirSync(wsBucketDir, { recursive: true });
  const id = makeSnapshotId(wsBucketDir, input.stepIdx);
  const snapDir = path6.join(wsBucketDir, id);
  fs4.mkdirSync(snapDir, { recursive: true });
  const entries = [];
  for (const [rel, item] of collected.entries()) {
    if (!item.existed || !item.bytes) {
      entries.push({ rel, size: 0, existed: false });
      continue;
    }
    const sha256 = crypto.createHash("sha256").update(item.bytes).digest("hex");
    const blobPath = getBlobPath(input.dataDir, sha256);
    fs4.mkdirSync(path6.dirname(blobPath), { recursive: true });
    if (!fs4.existsSync(blobPath)) {
      fs4.writeFileSync(blobPath, item.bytes);
    }
    entries.push({ rel, sha256, size: item.size, existed: true });
  }
  const manifest = {
    id,
    createdAt: (/* @__PURE__ */ new Date()).toISOString(),
    workspaceRoot: wsRoot,
    conversationId: input.conversationId,
    toolName: input.toolName,
    command: input.commandLine,
    files: entries
  };
  fs4.writeFileSync(path6.join(snapDir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}
`, "utf8");
  return id;
}
function listSnapshots(workspaceRoot, dataDir) {
  const wsKey = getWorkspaceKey(path6.resolve(workspaceRoot));
  const wsBucketDir = path6.join(getSnapshotsRoot(dataDir), wsKey);
  if (!fs4.existsSync(wsBucketDir)) return [];
  const out = [];
  for (const entry of fs4.readdirSync(wsBucketDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const snapDir = path6.join(wsBucketDir, entry.name);
    const manifestPath = path6.join(snapDir, "manifest.json");
    if (!fs4.existsSync(manifestPath)) continue;
    try {
      const parsed = JSON.parse(fs4.readFileSync(manifestPath, "utf8"));
      out.push({ ...parsed, dirPath: snapDir });
    } catch {
    }
  }
  return out.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}
function findSnapshot(workspaceRoot, dataDir, snapshotId) {
  const all = listSnapshots(workspaceRoot, dataDir);
  const found = all.find((s) => s.id === snapshotId);
  if (!found) {
    throw new Error(`Snapshot "${snapshotId}" not found for workspace ${workspaceRoot}`);
  }
  return found;
}
function isProbablyBinary(buf) {
  const limit = Math.min(buf.length, 4096);
  for (let i = 0; i < limit; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}
function diffSnapshot(workspaceRoot, dataDir, snapshotId) {
  const wsRoot = path6.resolve(workspaceRoot);
  const snap = findSnapshot(wsRoot, dataDir, snapshotId);
  const sections = [];
  for (const entry of snap.files) {
    const absTarget = isSafeRelativeChild(wsRoot, entry.rel);
    if (!absTarget) continue;
    let beforeBuf = null;
    if (entry.existed && entry.sha256) {
      const blobPath = getBlobPath(dataDir, entry.sha256);
      if (fs4.existsSync(blobPath)) {
        beforeBuf = fs4.readFileSync(blobPath);
      }
    }
    const afterExists = fs4.existsSync(absTarget) && fs4.statSync(absTarget).isFile();
    const afterBuf = afterExists ? fs4.readFileSync(absTarget) : null;
    if (beforeBuf && afterBuf && beforeBuf.equals(afterBuf)) {
      continue;
    }
    if (!beforeBuf && !afterBuf) {
      continue;
    }
    sections.push(`--- snapshot/${entry.rel}`);
    sections.push(`+++ workspace/${entry.rel}`);
    if (beforeBuf && isProbablyBinary(beforeBuf) || afterBuf && isProbablyBinary(afterBuf)) {
      sections.push(`Binary file differs (before=${beforeBuf?.length ?? 0}B, after=${afterBuf?.length ?? 0}B)`);
      continue;
    }
    const beforeLines = beforeBuf ? beforeBuf.toString("utf8").split(/\r?\n/) : [];
    const afterLines = afterBuf ? afterBuf.toString("utf8").split(/\r?\n/) : [];
    const maxLen = Math.max(beforeLines.length, afterLines.length);
    for (let i = 0; i < maxLen; i++) {
      const b = beforeLines[i];
      const a = afterLines[i];
      if (b === a) {
        if (b !== void 0) sections.push(` ${b}`);
      } else {
        if (b !== void 0) sections.push(`-${b}`);
        if (a !== void 0) sections.push(`+${a}`);
      }
    }
  }
  return sections.length > 0 ? sections.join("\n") : "No differences between snapshot and current workspace.";
}
function restoreSnapshot(workspaceRoot, dataDir, snapshotId, opts = {}) {
  const wsRoot = path6.resolve(workspaceRoot);
  const snap = findSnapshot(wsRoot, dataDir, snapshotId);
  const selected = opts.file ? snap.files.filter((f) => f.rel === opts.file.replace(/\\/g, "/")) : snap.files;
  const restored = [];
  const deleted = [];
  const skipped = [];
  if (selected.length === 0) {
    return { snapshotId, restored, deleted, skipped, dryRun: Boolean(opts.dryRun) };
  }
  let preRestoreSnapshotId;
  if (!opts.dryRun) {
    preRestoreSnapshotId = capturePreToolSnapshot({
      toolName: "agy-guard-restore",
      fileTargets: selected.map((f) => path6.resolve(wsRoot, f.rel)),
      ctx: { cwd: wsRoot, workspacePaths: [wsRoot], homeDir: wsRoot },
      config: {
        mode: "enforce",
        passDecision: "ask",
        lang: "auto",
        allowCommands: [],
        allowRules: [],
        snapshot: {
          enabled: true,
          maxFileBytes: 50 * 1024 * 1024,
          maxSnapshotBytes: 200 * 1024 * 1024,
          maxTotalBytes: 2 * 1024 * 1024 * 1024,
          retentionDays: 7
        }
      },
      dataDir,
      stepIdx: 0
    });
  }
  for (const entry of selected) {
    const absTarget = isSafeRelativeChild(wsRoot, entry.rel);
    if (!absTarget) {
      skipped.push(entry.rel);
      continue;
    }
    if (!entry.existed) {
      if (fs4.existsSync(absTarget)) {
        if (!opts.dryRun) {
          fs4.rmSync(absTarget, { force: true });
        }
        deleted.push(entry.rel);
      } else {
        skipped.push(entry.rel);
      }
      continue;
    }
    if (!entry.sha256) {
      skipped.push(entry.rel);
      continue;
    }
    const blobPath = getBlobPath(dataDir, entry.sha256);
    if (!fs4.existsSync(blobPath)) {
      skipped.push(entry.rel);
      continue;
    }
    if (!opts.dryRun) {
      fs4.mkdirSync(path6.dirname(absTarget), { recursive: true });
      fs4.copyFileSync(blobPath, absTarget);
    }
    restored.push(entry.rel);
  }
  return {
    snapshotId,
    preRestoreSnapshotId,
    restored,
    deleted,
    skipped,
    dryRun: Boolean(opts.dryRun)
  };
}
function gcSnapshots(dataDir, config) {
  const snapsRoot = getSnapshotsRoot(dataDir);
  if (!fs4.existsSync(snapsRoot)) return { removedSnapshots: 0, removedBlobs: 0 };
  const cutoffMs = Date.now() - config.snapshot.retentionDays * 24 * 60 * 60 * 1e3;
  const allSnaps = [];
  let removedSnapshots = 0;
  for (const bucket of fs4.readdirSync(snapsRoot, { withFileTypes: true })) {
    if (!bucket.isDirectory() || bucket.name === "blobs") continue;
    const bucketPath = path6.join(snapsRoot, bucket.name);
    for (const snapEntry of fs4.readdirSync(bucketPath, { withFileTypes: true })) {
      if (!snapEntry.isDirectory()) continue;
      const snapDir = path6.join(bucketPath, snapEntry.name);
      const manifestPath = path6.join(snapDir, "manifest.json");
      let createdMs = 0;
      const refs = /* @__PURE__ */ new Set();
      try {
        const m = JSON.parse(fs4.readFileSync(manifestPath, "utf8"));
        createdMs = Date.parse(m.createdAt) || 0;
        for (const f of m.files) {
          if (f.sha256) refs.add(f.sha256);
        }
      } catch {
        createdMs = 0;
      }
      if (createdMs < cutoffMs) {
        fs4.rmSync(snapDir, { recursive: true, force: true });
        removedSnapshots++;
      } else {
        allSnaps.push({ dirPath: snapDir, createdMs, refs });
      }
    }
  }
  const blobsRoot = getBlobsRoot(dataDir);
  if (getDirectorySizeBytes(blobsRoot) > config.snapshot.maxTotalBytes) {
    allSnaps.sort((a, b) => a.createdMs - b.createdMs);
    while (allSnaps.length > 0 && getDirectorySizeBytes(blobsRoot) > config.snapshot.maxTotalBytes) {
      const oldest = allSnaps.shift();
      fs4.rmSync(oldest.dirPath, { recursive: true, force: true });
      removedSnapshots++;
    }
  }
  const activeRefs = /* @__PURE__ */ new Set();
  for (const s of allSnaps) {
    for (const r of s.refs) activeRefs.add(r);
  }
  let removedBlobs = 0;
  if (fs4.existsSync(blobsRoot)) {
    for (const shard of fs4.readdirSync(blobsRoot, { withFileTypes: true })) {
      if (!shard.isDirectory()) continue;
      const shardDir = path6.join(blobsRoot, shard.name);
      for (const blob of fs4.readdirSync(shardDir, { withFileTypes: true })) {
        if (blob.isFile() && !activeRefs.has(blob.name)) {
          fs4.rmSync(path6.join(shardDir, blob.name), { force: true });
          removedBlobs++;
        }
      }
    }
  }
  return { removedSnapshots, removedBlobs };
}

// src/cli/runner.ts
var registeredAuditHandler = null;
function getFlagValue(args, flag) {
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  return void 0;
}
function formatHelp() {
  return [
    "agy-guard 0.1.0 \u2014 Local safety net for Google Antigravity",
    "",
    "Usage:",
    "  agy-guard check <command> [--json]           Dry-run evaluate a shell command",
    "  agy-guard snapshots [--workspace <dir>] [--json]",
    "                                               List pre-write/pre-delete snapshots",
    "  agy-guard diff <id> [--workspace <dir>]      Show diff between snapshot and workspace",
    "  agy-guard restore <id> [--file <rel>] [--dry-run] [--yes]",
    "                                               Restore files from a snapshot",
    "  agy-guard audit [--path <dir>] [--json|--md] [--fail-on <severity>]",
    "                                               Offline read-only plugin/config audit",
    "  agy-guard status                             Show active configuration and data dir",
    "  agy-guard --help | --version"
  ].join("\n");
}
function runCli(argv, opts = {}) {
  const env = opts.env ?? process.env;
  const homeDir = opts.homeDir ?? resolveHomeDir(env);
  const dataDir = opts.dataDir ?? resolveDataDir(env, homeDir);
  const cwd = path7.resolve(opts.cwd ?? process.cwd());
  const cmd = argv[0];
  if (!cmd || cmd === "-h" || cmd === "--help" || cmd === "help") {
    return { exitCode: 0, stdout: `${formatHelp()}
`, stderr: "" };
  }
  if (cmd === "-v" || cmd === "--version") {
    return { exitCode: 0, stdout: "0.1.0\n", stderr: "" };
  }
  const rest = argv.slice(1);
  const jsonMode = rest.includes("--json");
  if (cmd === "status") {
    const config = loadConfig([cwd], dataDir);
    const out = { version: "0.1.0", cwd, dataDir, config };
    return { exitCode: 0, stdout: `${JSON.stringify(out, null, 2)}
`, stderr: "" };
  }
  if (cmd === "check") {
    const cmdTokens = rest.filter((a) => a !== "--json");
    const commandLine = cmdTokens.join(" ").trim();
    if (!commandLine) {
      return { exitCode: 1, stdout: "", stderr: "Usage: agy-guard check <command> [--json]\n" };
    }
    const ctx = { cwd, workspacePaths: [cwd], homeDir };
    const config = loadConfig([cwd], dataDir);
    const match = evaluateCommand(commandLine, ctx);
    const result = match ? {
      decision: match.decision,
      ruleId: match.ruleId,
      reason: formatDecisionReason(match, config, env)
    } : { decision: config.passDecision, ruleId: null, reason: null };
    const stdout = jsonMode ? `${JSON.stringify(result, null, 2)}
` : match ? `${match.decision.toUpperCase()} [${match.ruleId}]: ${result.reason}
` : `OK (${config.passDecision})
`;
    return { exitCode: match ? 2 : 0, stdout, stderr: "" };
  }
  if (cmd === "snapshots") {
    const ws = path7.resolve(getFlagValue(rest, "--workspace") ?? cwd);
    const snaps = listSnapshots(ws, dataDir);
    if (jsonMode) {
      return { exitCode: 0, stdout: `${JSON.stringify(snaps, null, 2)}
`, stderr: "" };
    }
    if (snaps.length === 0) {
      return { exitCode: 0, stdout: `No snapshots found for ${ws}
`, stderr: "" };
    }
    const lines = snaps.map(
      (s) => `${s.id}  ${s.createdAt}  ${s.toolName}  (${s.files.length} file(s))${s.command ? `  ${s.command.slice(0, 60)}` : ""}`
    );
    return { exitCode: 0, stdout: `${lines.join("\n")}
`, stderr: "" };
  }
  if (cmd === "diff") {
    const id = rest.find((a) => !a.startsWith("-"));
    if (!id) {
      return { exitCode: 1, stdout: "", stderr: "Usage: agy-guard diff <id> [--workspace <dir>]\n" };
    }
    const ws = path7.resolve(getFlagValue(rest, "--workspace") ?? cwd);
    try {
      const diff = diffSnapshot(ws, dataDir, id);
      return { exitCode: 0, stdout: `${diff}
`, stderr: "" };
    } catch (err) {
      return { exitCode: 1, stdout: "", stderr: `${String(err)}
` };
    }
  }
  if (cmd === "restore") {
    const id = rest.find((a) => !a.startsWith("-") && a !== getFlagValue(rest, "--file") && a !== getFlagValue(rest, "--workspace"));
    if (!id) {
      return { exitCode: 1, stdout: "", stderr: "Usage: agy-guard restore <id> [--file <rel>] [--dry-run] [--yes]\n" };
    }
    const dryRun = rest.includes("--dry-run");
    const yes = rest.includes("--yes") || rest.includes("-y");
    if (!dryRun && !yes) {
      return {
        exitCode: 1,
        stdout: "",
        stderr: "Refusing to overwrite workspace without --yes (preview first with --dry-run).\n"
      };
    }
    const ws = path7.resolve(getFlagValue(rest, "--workspace") ?? cwd);
    const file = getFlagValue(rest, "--file");
    try {
      const res2 = restoreSnapshot(ws, dataDir, id, { file, dryRun });
      return { exitCode: 0, stdout: `${JSON.stringify(res2, null, 2)}
`, stderr: "" };
    } catch (err) {
      return { exitCode: 1, stdout: "", stderr: `${String(err)}
` };
    }
  }
  if (cmd === "audit") {
    const handler = registeredAuditHandler ?? handleAuditCli;
    return handler(rest, { cwd, dataDir, homeDir, env });
  }
  return { exitCode: 1, stdout: "", stderr: `Unknown command "${cmd}". Run "agy-guard --help".
` };
}

// src/cli/main.ts
var res = runCli(process.argv.slice(2));
if (res.stdout) process.stdout.write(res.stdout);
if (res.stderr) process.stderr.write(res.stderr);
process.exit(res.exitCode);
