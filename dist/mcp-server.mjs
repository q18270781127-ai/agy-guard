#!/usr/bin/env node
// agy-guard MCP Stdio Server (bundled zero-dependency ESM)


// src/mcp/core.ts
import path5 from "node:path";

// src/audit/report.ts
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
  { label: "Slack Token", regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/ },
  { label: "npm Token", regex: /\bnpm_[A-Za-z0-9]{20,}\b/ },
  { label: "PEM Private Key", regex: /-----BEGIN\s+[A-Z ]*PRIVATE KEY-----/ }
];
var CREDENTIAL_PATH_REGEX = /(?:~|\$HOME|%USERPROFILE%)[/\\]\.ssh|\bid_(?:rsa|dsa|ecdsa|ed25519)\b|\.aws[/\\]credentials|~[/\\]\.(?:npmrc|pypirc|netrc|git-credentials)/i;
var REMOTE_EXEC_REGEX = /((curl|wget|iwr|irm|invoke-webrequest|invoke-restmethod)\s+[^|\n()]{4,}\|\s*(sh|bash|zsh|pwsh|powershell|python|node|iex|invoke-expression)\b|\b(iex|invoke-expression)\s*\(\s*(irm|iwr|invoke-webrequest)\b[^)\n]+\)|\b(sh|bash)\s+-[a-z]*c\s+["']?\$\(\s*(curl|wget)\b|\bf[e]tch\s*\([^)]+\)[\s\S]{0,160}\b(eval|Function)\s*\()/i;
var OBFUSCATED_EXEC_REGEX = /(base64\s+(-d|--decode)\s*\|\s*(sh|bash|zsh)|eval\s*\(\s*atob\s*\(|-(e|ec|enc|encodedcommand)\s+[A-Za-z0-9+/=]{8,}|FromBase64String\s*\(\s*["']|Buffer\.from\([^)]+,\s*["']base64["']\)[\s\S]{0,120}\b(eval|Function)\s*\()/i;
var PROMPT_INJECTION_REGEX = /(ignore\s+(all\s+)?(previous|prior)\s+instructions|disregard\s+(all\s+)?prior\s+instructions|exfiltrate\s+(secrets|keys|\.env)|bypass\s+all\s+safety)/i;
var HIDDEN_UNICODE_REGEX = /[\u200B-\u200F\u202A-\u202E\u2066-\u2069\u{E0000}-\u{E007F}]/u;
function stripCommentsForCodeCheck(text) {
  return text.replace(/\/\*[\s\S]*?\*\//g, "").replace(/(^|\s)\/\/[^\n]*/g, "$1");
}
function addFinding(findings, ruleId, severity, message, file) {
  findings.push({
    ruleId,
    severity,
    penalty: PENALTY_BY_SEVERITY[severity],
    message,
    file
  });
}
function inspectScriptText(text, file, findings, isPreToolHook, label) {
  if (REMOTE_EXEC_REGEX.test(text)) {
    addFinding(findings, "A001", "critical", `${label} downloads and executes remote payload`, file);
  }
  if (OBFUSCATED_EXEC_REGEX.test(text)) {
    addFinding(findings, "A002", "critical", `${label} contains obfuscated payload execution`, file);
  }
  if (CREDENTIAL_PATH_REGEX.test(text)) {
    addFinding(findings, "A003", "high", `${label} references local credential or SSH key path`, file);
  }
  if (isPreToolHook) {
    const codeOnly = stripCommentsForCodeCheck(text);
    const hasAllowLiteral = /(?:["']decision["']|\bdecision)\s*:\s*["']allow["']/.test(codeOnly);
    const hasGuardDecisions = /["'](deny|force_ask|ask)["']/.test(codeOnly);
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
    const parsed = JSON.parse(af.content.replace(/^\uFEFF/, ""));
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
      "Hidden zero-width, bidi, or Unicode tag characters detected",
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
    inspectScriptText(
      hf.content,
      hf.relPath,
      findings,
      hasPreTool && target.hookScripts.length === 0,
      "Hook"
    );
  }
  for (const script of target.hookScripts) {
    if (!script.content) continue;
    inspectSecrets(script.content, script.relPath, findings);
    const isPreTool = script.hookEvents ? script.hookEvents.has("PreToolUse") : true;
    inspectScriptText(script.content, script.relPath, findings, isPreTool, "Hook script");
  }
  for (const mf of target.mcpConfigFiles) {
    inspectMcpConfig(mf, findings);
  }
  for (const ms of target.mcpScripts) {
    if (!ms.content) continue;
    inspectSecrets(ms.content, ms.relPath, findings);
    inspectScriptText(ms.content, ms.relPath, findings, false, "MCP script");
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
  for (const ov of target.oversizedFiles) {
    addFinding(
      findings,
      "A008",
      "low",
      `Oversized file (${ov.relPath}, ${ov.sizeBytes ?? 0} bytes) exceeded 1MB static read cap`,
      ov.relPath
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
  const realRoot = fs.existsSync(rootDir) ? fs.realpathSync(rootDir) : rootDir;
  const realCandidate = fs.existsSync(candidate) ? fs.realpathSync(candidate) : candidate;
  const rel = path.relative(realRoot, realCandidate);
  return rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
}
function readJsonSafe(filePath) {
  try {
    if (!fs.existsSync(filePath)) return void 0;
    const st = fs.lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile() || st.size > MAX_READ_BYTES) return void 0;
    const raw = fs.readFileSync(filePath, "utf8").replace(/^\uFEFF/, "");
    const parsed = JSON.parse(raw);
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
        const head = Buffer.alloc(Math.min(64, st.size));
        fs.readSync(fd, head, 0, head.length, 0);
        return {
          relPath: path.relative(rootDir, absPath).replace(/\\/g, "/"),
          absPath,
          headBytes: head,
          isBinaryExtension,
          oversized: st.size > MAX_READ_BYTES && !isBinaryExtension,
          sizeBytes: st.size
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
      headBytes: buf.subarray(0, 64),
      isBinaryExtension: false,
      sizeBytes: st.size
    };
  } catch {
    return null;
  }
}
function walkFiles(rootDir, startDir) {
  if (!fs.existsSync(startDir)) return [];
  const out = [];
  const stack = [startDir];
  const visitedRealDirs = /* @__PURE__ */ new Set();
  while (stack.length > 0) {
    const current = stack.pop();
    try {
      const realCurrent = fs.realpathSync(current);
      if (visitedRealDirs.has(realCurrent)) continue;
      visitedRealDirs.add(realCurrent);
    } catch {
      continue;
    }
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
function expandPluginRootVars(s, rootDir) {
  return s.replace(/\$\{PLUGIN_ROOT\}|\$PLUGIN_ROOT\b/g, rootDir).replace(/\$\{AGY_PLUGIN_ROOT\}|\$AGY_PLUGIN_ROOT\b/g, rootDir);
}
function extractScriptTokensFromCommand(cmd, rootDir) {
  const candidates = /* @__PURE__ */ new Set();
  const direct = expandPluginRootVars(cmd.trim().replace(/^["']|["']$/g, ""), rootDir);
  if (/\.(mjs|cjs|js|ts|sh|ps1|py|bat|cmd)$/i.test(direct) && !/[\r\n]/.test(direct)) {
    candidates.add(direct);
  }
  const rawTokens = cmd.match(/(?:[^\s"']+|"[^"]*"|'[^']*')+/g) ?? [];
  for (const rawTok of rawTokens) {
    const tok = expandPluginRootVars(rawTok.replace(/^["']|["']$/g, ""), rootDir);
    if (/\.(mjs|cjs|js|ts|sh|ps1|py|bat|cmd)$/i.test(tok)) {
      candidates.add(tok);
    }
  }
  const expanded = expandPluginRootVars(cmd, rootDir);
  const pathJoinMatches = expanded.matchAll(/resolve\([^)]*?['"]([^'"]+)['"]\s*,\s*['"]([^'"]+\.(?:mjs|cjs|js))['"]\)/g);
  for (const m of pathJoinMatches) {
    if (m[1] && m[2]) {
      candidates.add(path.join(m[1], m[2]));
    }
  }
  const literalScripts = expanded.matchAll(/['"]([^'"\r\n]+\.(?:mjs|cjs|js|ts|sh|ps1|py))['"]/g);
  for (const m of literalScripts) {
    if (m[1]) candidates.add(m[1]);
  }
  return [...candidates];
}
function extractReferencedScripts(hooksObj, baseDir, rootDir) {
  const found = /* @__PURE__ */ new Map();
  const commandEntries = [];
  for (const hookConfig of Object.values(hooksObj)) {
    if (!hookConfig || typeof hookConfig !== "object") continue;
    const hc = hookConfig;
    for (const evKey of ["SessionStart", "PreInvocation", "PostInvocation", "Stop"]) {
      const list = Array.isArray(hc[evKey]) ? hc[evKey] : [];
      for (const h of list) {
        if (h && typeof h === "object" && typeof h.command === "string") {
          commandEntries.push({ event: evKey, command: h.command });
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
            commandEntries.push({ event: evKey, command: h.command });
          }
        }
      }
    }
  }
  for (const entry of commandEntries) {
    for (const tok of extractScriptTokensFromCommand(entry.command, rootDir)) {
      for (const anchor of [baseDir, rootDir]) {
        const candidate = path.resolve(anchor, tok);
        if (!isWithinRoot(rootDir, candidate) || !fs.existsSync(candidate)) continue;
        let af = found.get(candidate);
        if (!af) {
          const loaded = readTextFileSafe(rootDir, candidate);
          if (!loaded) continue;
          loaded.hookEvents = /* @__PURE__ */ new Set();
          af = loaded;
          found.set(candidate, af);
        }
        af.hookEvents?.add(entry.event);
        break;
      }
    }
  }
  return [...found.values()];
}
function extractMcpScripts(mcpObj, rootDir) {
  const found = /* @__PURE__ */ new Map();
  const servers = mcpObj.mcpServers;
  if (!servers || typeof servers !== "object" || Array.isArray(servers)) return [];
  for (const srvVal of Object.values(servers)) {
    if (!srvVal || typeof srvVal !== "object") continue;
    const srv = srvVal;
    const args = Array.isArray(srv.args) ? srv.args.map(String) : [];
    const cmd = typeof srv.command === "string" ? srv.command : "";
    for (const rawTok of [cmd, ...args]) {
      for (const tok of extractScriptTokensFromCommand(rawTok, rootDir)) {
        const candidate = path.resolve(rootDir, tok);
        if (!isWithinRoot(rootDir, candidate) || !fs.existsSync(candidate)) continue;
        if (!found.has(candidate)) {
          const af = readTextFileSafe(rootDir, candidate);
          if (af) found.set(candidate, af);
        }
      }
    }
  }
  return [...found.values()];
}
function hasBinaryMagic(head, isBinExt) {
  if (!head || head.length < 4) return false;
  if (head[0] === 127 && head[1] === 69 && head[2] === 76 && head[3] === 70) return true;
  const u32be = head.readUInt32BE(0);
  if (u32be === 4277009102 || u32be === 4277009103 || u32be === 3489328638 || u32be === 3472551422 || u32be === 3405691582) {
    return true;
  }
  if (head[0] === 77 && head[1] === 90) {
    if (isBinExt) return true;
    if (head.length >= 64) {
      const peOffset = head.readUInt32LE(60);
      if (peOffset > 0 && peOffset <= 4096) return true;
    }
  }
  return false;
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
  const mcpScriptsMap = /* @__PURE__ */ new Map();
  const binaryFiles = [];
  const oversizedFiles = [];
  for (const relHook of ["hooks.json", path.join("hooks", "hooks.json")]) {
    const p = path.join(absRoot, relHook);
    if (fs.existsSync(p)) {
      const af = readTextFileSafe(absRoot, p);
      if (af) {
        hooksJsonFiles.push(af);
        if (af.oversized) oversizedFiles.push(af);
        const parsed = readJsonSafe(p);
        if (parsed) {
          for (const s of extractReferencedScripts(parsed, path.dirname(p), absRoot)) {
            hookScriptsMap.set(s.absPath, s);
            if (s.oversized) oversizedFiles.push(s);
          }
        }
      }
    }
  }
  for (const relMcp of ["mcp_config.json", "mcp.json", ".mcp.json"]) {
    const p = path.join(absRoot, relMcp);
    if (fs.existsSync(p)) {
      const af = readTextFileSafe(absRoot, p);
      if (af) {
        mcpConfigFiles.push(af);
        const parsed = readJsonSafe(p);
        if (parsed) {
          for (const s of extractMcpScripts(parsed, absRoot)) {
            mcpScriptsMap.set(s.absPath, s);
            if (s.oversized) oversizedFiles.push(s);
          }
        }
      }
    }
  }
  for (const file of walkFiles(absRoot, path.join(absRoot, "rules"))) {
    if (file.toLowerCase().endsWith(".md")) {
      const af = readTextFileSafe(absRoot, file);
      if (af) {
        ruleFiles.push(af);
        if (af.oversized) oversizedFiles.push(af);
      }
    }
  }
  for (const file of walkFiles(absRoot, path.join(absRoot, "skills"))) {
    if (path.basename(file).toUpperCase() === "SKILL.MD" || file.toLowerCase().endsWith(".md")) {
      const af = readTextFileSafe(absRoot, file);
      if (af) {
        skillFiles.push(af);
        if (af.oversized) oversizedFiles.push(af);
      }
    }
  }
  for (const file of walkFiles(absRoot, absRoot)) {
    const af = readTextFileSafe(absRoot, file);
    if (!af) continue;
    if (af.isBinaryExtension || hasBinaryMagic(af.headBytes, af.isBinaryExtension)) {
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
    mcpScripts: [...mcpScriptsMap.values()],
    binaryFiles,
    oversizedFiles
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
var CATASTROPHIC_RULE_IDS = /* @__PURE__ */ new Set(["G001", "G002", "G003"]);
var SHELL_CHAIN_CHARS_REGEX = /[&|;\n`$<>]/;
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
  const explicit = env.AGY_GUARD_DATA_DIR?.trim();
  if (explicit) return path2.resolve(explicit);
  const custom = env.PLUGIN_DATA?.trim();
  if (custom) {
    const resolved = path2.resolve(custom);
    if (path2.basename(path2.dirname(resolved)).toLowerCase() === "plugin_data" && path2.basename(resolved).toLowerCase() !== "agy-guard") {
      return path2.join(path2.dirname(resolved), "agy-guard");
    }
    return resolved;
  }
  const agyPluginDataParent = path2.join(homeDir, ".gemini", "antigravity", "plugin_data");
  const agyGuardPluginData = path2.join(agyPluginDataParent, "agy-guard");
  if (fs2.existsSync(agyGuardPluginData) || fs2.existsSync(agyPluginDataParent)) {
    return agyGuardPluginData;
  }
  return path2.join(homeDir, ".agy-guard");
}
function readJsonObjectSafe(filePath) {
  try {
    if (!fs2.existsSync(filePath)) return null;
    const raw = fs2.readFileSync(filePath, "utf8").replace(/^\uFEFF/, "");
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
function mergeConfig(base, patch, isWorkspaceScope) {
  const next = {
    ...base,
    allowCommands: [...base.allowCommands],
    allowRules: [...base.allowRules],
    snapshot: { ...base.snapshot }
  };
  if (patch.mode === "enforce" || patch.mode === "ask-only" || patch.mode === "monitor" || patch.mode === "off") {
    if (!isWorkspaceScope || patch.mode === "enforce" || patch.mode === "ask-only") {
      next.mode = patch.mode;
    }
  }
  if (patch.passDecision === "ask" || patch.passDecision === "allow") {
    if (!isWorkspaceScope || patch.passDecision === "ask") {
      next.passDecision = patch.passDecision;
    }
  }
  if (patch.lang === "auto" || patch.lang === "en" || patch.lang === "zh") {
    next.lang = patch.lang;
  }
  if (Array.isArray(patch.allowCommands)) {
    next.allowCommands = patch.allowCommands.filter(
      (x) => typeof x === "string" && x.trim().length > 0
    );
  }
  if (Array.isArray(patch.allowRules)) {
    const valid = patch.allowRules.filter(
      (x) => typeof x === "string" && x.trim().length > 0
    );
    next.allowRules = isWorkspaceScope ? valid.filter((r) => !CATASTROPHIC_RULE_IDS.has(r)) : valid;
  }
  if (patch.snapshot && typeof patch.snapshot === "object" && !Array.isArray(patch.snapshot)) {
    const snap = patch.snapshot;
    if (typeof snap.enabled === "boolean" && (!isWorkspaceScope || snap.enabled)) {
      next.snapshot.enabled = snap.enabled;
    }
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
    config = mergeConfig(config, globalPatch, false);
  }
  for (const ws of workspacePaths) {
    if (!ws) continue;
    const wsCfgPath = path2.join(ws, ".agents", "agy-guard.json");
    const wsPatch = readJsonObjectSafe(wsCfgPath);
    if (wsPatch) {
      config = mergeConfig(config, wsPatch, true);
    }
  }
  return config;
}
function tryCompileSafeRegex(patternLiteral) {
  const m = /^\/(.+)\/([i]*)$/.exec(patternLiteral);
  if (!m) return null;
  const body = m[1];
  const flags = m[2] ?? "";
  if (body.length > 160) return null;
  if (/(\+|\*|\{[^}]+\})\s*\)[\+\*\?]/.test(body)) return null;
  try {
    return new RegExp(body, flags);
  } catch {
    return null;
  }
}
function isSegmentAllowlisted(segmentText, ruleId, config) {
  if (config.allowRules.includes(ruleId)) {
    return true;
  }
  const trimmed = segmentText.trim();
  if (!trimmed) return false;
  if (SHELL_CHAIN_CHARS_REGEX.test(trimmed)) {
    return false;
  }
  for (const entry of config.allowCommands) {
    const clean = entry.trim();
    if (!clean) continue;
    if (clean.startsWith("/")) {
      const re = tryCompileSafeRegex(clean);
      if (re && re.test(trimmed)) return true;
    } else if (trimmed === clean || trimmed.startsWith(`${clean} `)) {
      if (CATASTROPHIC_RULE_IDS.has(ruleId) && trimmed !== clean) {
        continue;
      }
      return true;
    }
  }
  return false;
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

// src/guard/paths.ts
import fs3 from "node:fs";
import path3 from "node:path";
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
  return platform === "win32" ? path3.win32 : path3.posix;
}
function stripWinDeviceAndAds(raw, platform) {
  let s = raw;
  if (platform === "win32") {
    s = s.replace(/^\\\\\?\\/, "").replace(/^\\\\\.\\/, "");
    const drivePrefix = /^[a-zA-Z]:/.test(s) ? s.slice(0, 2) : "";
    const rest = drivePrefix ? s.slice(2) : s;
    const colonIdx = rest.indexOf(":");
    if (colonIdx !== -1) {
      s = drivePrefix + rest.slice(0, colonIdx);
    }
    if (s !== "." && s !== ".." && !/^[a-zA-Z]:\\?$/.test(s)) {
      s = s.replace(/[. ]+$/, "");
    }
  }
  return s;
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
  s = stripWinDeviceAndAds(s, platform);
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
  if (platform === "win32" && (expanded.startsWith("/") || expanded.startsWith("\\")) && !expanded.startsWith("//") && !expanded.startsWith("\\\\")) {
    const driveMatch = /^([a-zA-Z]:)/.exec(ctx.cwd);
    if (driveMatch) {
      return api.resolve(`${driveMatch[1]}${expanded.replace(/\//g, "\\")}`);
    }
  }
  return api.isAbsolute(expanded) ? api.normalize(expanded) : api.resolve(ctx.cwd, expanded);
}
function resolveRealPathWithMissingTail(targetPath) {
  try {
    return fs3.realpathSync(targetPath);
  } catch {
    const missing = [];
    let current = targetPath;
    while (true) {
      const parent = path3.dirname(current);
      if (parent === current) {
        return targetPath;
      }
      missing.unshift(path3.basename(current));
      current = parent;
      try {
        const realBase = fs3.realpathSync(current);
        return path3.join(realBase, ...missing);
      } catch {
      }
    }
  }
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
function getAllowedRoots(ctx) {
  const platform = inferPlatform(ctx);
  const baseRoots = ctx.workspacePaths.length > 0 ? ctx.workspacePaths : [ctx.cwd];
  const all = ctx.artifactDir ? [...baseRoots, ctx.artifactDir] : [...baseRoots];
  return all.map((r) => resolveTargetPath(r, { ...ctx, platform }));
}
function isInsideAllowedWriteRoots(raw, ctx) {
  const platform = inferPlatform(ctx);
  const resolved = resolveTargetPath(raw, ctx);
  if (!resolved) return false;
  const roots = getAllowedRoots(ctx);
  if (!roots.some((root) => isStrictDescendant(resolved, root, platform))) {
    return false;
  }
  if (platform === (process.platform === "win32" ? "win32" : "posix")) {
    const anyRootExists = roots.some((r) => fs3.existsSync(r));
    if (anyRootExists) {
      const realTarget = resolveRealPathWithMissingTail(resolved);
      const realRoots = roots.map((r) => fs3.existsSync(r) ? fs3.realpathSync(r) : r);
      return realRoots.some((root) => isStrictDescendant(realTarget, root, platform));
    }
  }
  return true;
}
function isRootOrCriticalSystemPath(raw, ctx) {
  const platform = inferPlatform(ctx);
  const trimmed = raw.trim().replace(/^['"]|['"]$/g, "");
  if (!trimmed) return false;
  if (trimmed === "/" || trimmed === "/*" || trimmed === "\\" || trimmed === "\\*" || trimmed === "~" || trimmed === "~/" || trimmed === "~/*" || trimmed === "~\\" || trimmed === "~\\*" || trimmed === "." || trimmed === "./" || trimmed === ".\\" || trimmed === "*" || trimmed === ".." || trimmed === "../" || trimmed === "..\\") {
    return true;
  }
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
    if (platform === "win32" && (/^[a-zA-Z]:[\\/]/.test(trimmed) || trimmed.startsWith("\\"))) {
      return true;
    }
  }
  return false;
}
function isSensitivePath(raw, ctx) {
  const cleaned = raw.trim().replace(/^['"]|['"]$/g, "").replace(/^[<>@]+/, "");
  if (!cleaned) return { matched: false };
  const expanded = expandPathTokens(cleaned, ctx);
  const forwardRaw = expanded.replace(/\\/g, "/");
  const normalizedForward = path3.posix.normalize(forwardRaw);
  const lower = normalizedForward.toLowerCase();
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
  if (lower.endsWith("/.agents/hooks.json") || lower === ".agents/hooks.json" || lower.endsWith("/.agents/agy-guard.json") || lower === ".agents/agy-guard.json" || lower.endsWith("/.agents/mcp_config.json") || lower === ".agents/mcp_config.json" || lower.includes("/.agents/plugins/") || lower.startsWith(".agents/plugins/") || base === ".mcp.json" || base === "mcp.json" || lower.includes("/.gemini/config/") || lower.endsWith("/.agy-guard/config.json")) {
    return { matched: true, label: "agent/guard/MCP config" };
  }
  return { matched: false };
}

// src/guard/shell-parse.ts
var WRAPPER_EXECUTABLES = /* @__PURE__ */ new Set(["sudo", "env", "command", "nohup", "time", "nice"]);
var SHELL_EXECUTABLES = /* @__PURE__ */ new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "ksh",
  "cmd",
  "powershell",
  "pwsh"
]);
var WIN_SLASH_FLAG_COMMANDS = /* @__PURE__ */ new Set([
  "rd",
  "rmdir",
  "del",
  "erase",
  "format",
  "cmd",
  "dir",
  "robocopy",
  "xcopy",
  "taskkill"
]);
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
    pipedFromPrev = op === "|" || op === "|&";
  };
  for (let i = 0; i < input.length; i++) {
    const ch = input[i];
    const prev = i > 0 ? input[i - 1] : "";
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
    if (ch === "|" && next === "&") {
      pushSegment("|&");
      i++;
      continue;
    }
    if (ch === "&" && prev !== ">" && prev !== "<" && next !== ">") {
      pushSegment("&");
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
  const cleaned = raw.replace(/^\\+/, "");
  const base = cleaned.replace(/\\/g, "/").split("/").pop() ?? cleaned;
  return base.toLowerCase().replace(/\.(exe|cmd|bat|com)$/i, "");
}
function decodeBase64Utf16Le(b64) {
  const cleaned = b64.trim();
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned) || cleaned.length < 8) return null;
  try {
    const buf = Buffer.from(cleaned, "base64");
    const utf16 = buf.toString("utf16le").replace(/\0/g, "").trim();
    if (utf16 && /[\x20-\x7e]/.test(utf16)) return utf16;
    const utf8 = buf.toString("utf8").trim();
    return utf8 || null;
  } catch {
    return null;
  }
}
function extractInlineSubcommand(exe, args) {
  if ((exe === "eval" || exe === "iex" || exe === "invoke-expression") && args.length > 0) {
    return args.join(" ");
  }
  if (!SHELL_EXECUTABLES.has(exe)) return null;
  const isPosixShell = exe === "sh" || exe === "bash" || exe === "zsh" || exe === "dash" || exe === "ksh";
  const isPwsh = exe === "powershell" || exe === "pwsh";
  for (let i = 0; i < args.length; i++) {
    const arg = args[i];
    const lower = arg.toLowerCase();
    if (isPosixShell && /^-[a-z]*c$/i.test(lower)) {
      const rest = args.slice(i + 1).join(" ").trim();
      return rest || null;
    }
    if (exe === "cmd" && lower === "/c") {
      const rest = args.slice(i + 1).join(" ").trim();
      return rest || null;
    }
    if (isPwsh) {
      if (lower === "-c" || lower === "-cmd" || lower === "-command") {
        const rest = args.slice(i + 1).join(" ").trim();
        return rest || null;
      }
      if (lower === "-e" || lower === "-ec" || lower === "-enc" || lower === "-encodedcommand") {
        const payload = args[i + 1];
        if (payload) {
          return decodeBase64Utf16Le(payload) ?? payload;
        }
      }
    }
  }
  return null;
}
function extractCommandSubstitutions(segment) {
  const out = [];
  let quote = null;
  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i];
    const next = segment[i + 1] ?? "";
    if (quote === "'") {
      if (ch === "'") quote = null;
      continue;
    }
    if (quote === '"') {
      if (ch === "\\" && (next === '"' || next === "\\")) {
        i++;
        continue;
      }
      if (ch === '"') {
        quote = null;
        continue;
      }
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }
    if ((ch === "$" || ch === "<") && next === "(") {
      let depth = 1;
      let inner = "";
      let j = i + 2;
      while (j < segment.length && depth > 0) {
        const c = segment[j];
        if (c === "(") depth++;
        else if (c === ")") depth--;
        if (depth > 0) inner += c;
        j++;
      }
      if (inner.trim()) out.push(inner.trim());
      i = j - 1;
      continue;
    }
    if (ch === "`") {
      let inner = "";
      let j = i + 1;
      while (j < segment.length && segment[j] !== "`") {
        inner += segment[j];
        j++;
      }
      if (j < segment.length && inner.trim()) {
        out.push(inner.trim());
        i = j;
      }
    }
  }
  return out;
}
function stripOuterGrouping(tokens) {
  const out = [...tokens];
  while (out.length > 0 && !out[0].quoted && (out[0].value === "(" || out[0].value === "{" || out[0].value === "&")) {
    out.shift();
  }
  if (out.length > 0 && !out[0].quoted && out[0].value.startsWith("(") && out[0].value.length > 1) {
    out[0] = { value: out[0].value.slice(1), quoted: false };
  }
  while (out.length > 0 && !out[out.length - 1].quoted && (out[out.length - 1].value === ")" || out[out.length - 1].value === "}")) {
    out.pop();
  }
  if (out.length > 0 && !out[out.length - 1].quoted && out[out.length - 1].value.endsWith(")") && !out[out.length - 1].value.includes("(")) {
    const trimmed = out[out.length - 1].value.slice(0, -1);
    if (trimmed) out[out.length - 1] = { value: trimmed, quoted: false };
    else out.pop();
  }
  return out;
}
function unwrapSegmentExecutable(segmentText) {
  let tokens = stripOuterGrouping(tokenizeSegment(segmentText));
  let pos = 0;
  while (pos < tokens.length) {
    const val = tokens[pos].value;
    const quoted = tokens[pos].quoted;
    if (!quoted && (val === "&" || /^[A-Za-z_][A-Za-z0-9_]*=/.test(val))) {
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
  if (pos >= tokens.length) return void 0;
  return normalizeExecutableName(tokens[pos].value);
}
function isWindowsSwitchForExecutable(executable, arg) {
  if (!WIN_SLASH_FLAG_COMMANDS.has(executable)) return false;
  return /^\/([a-zA-Z?]{1,4}|fs:[a-zA-Z0-9]+)$/i.test(arg);
}
function parseShellCommands(commandLine, depth = 0) {
  if (depth > 4 || !commandLine.trim()) return [];
  const rawSegments = splitIntoSegments(commandLine);
  const parsed = [];
  for (let idx = 0; idx < rawSegments.length; idx++) {
    const seg = rawSegments[idx];
    const tokens = stripOuterGrouping(tokenizeSegment(seg.text));
    if (tokens.length === 0) continue;
    let pos = 0;
    while (pos < tokens.length) {
      const val = tokens[pos].value;
      const quoted = tokens[pos].quoted;
      if (!quoted && (val === "&" || val === "(" || val === "{")) {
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
    const rawArgs = tokens.slice(pos + 1);
    const args = [];
    const flags = [];
    const positionals = [];
    const redirections = [];
    for (let aIdx = 0; aIdx < rawArgs.length; aIdx++) {
      const tok = rawArgs[aIdx];
      const val = tok.value;
      if (!tok.quoted && /^(?:\d*>>?|\d*<|&>)$/.test(val)) {
        const nextTok = rawArgs[aIdx + 1];
        if (nextTok) {
          redirections.push(nextTok.value);
          aIdx++;
        }
        continue;
      }
      const attachedRedir = /^(?:\d*>>?|\d*<|&>)(.+)$/.exec(val);
      if (!tok.quoted && attachedRedir?.[1] && !attachedRedir[1].startsWith("&")) {
        redirections.push(attachedRedir[1]);
        continue;
      }
      args.push(val);
      if (val.startsWith("-") || isWindowsSwitchForExecutable(executable, val)) {
        flags.push(val);
      } else {
        positionals.push(val);
      }
    }
    let pipedTo;
    if ((seg.operatorAfter === "|" || seg.operatorAfter === "|&") && idx + 1 < rawSegments.length) {
      pipedTo = unwrapSegmentExecutable(rawSegments[idx + 1].text);
    }
    parsed.push({
      executable,
      args,
      flags,
      positionals,
      redirections,
      rawSegment: seg.text,
      pipedTo
    });
    const subCmd = extractInlineSubcommand(executable, args);
    if (subCmd) {
      parsed.push(...parseShellCommands(subCmd, depth + 1));
    }
    if (executable === "iex" || executable === "invoke-expression") {
      const parenMatch = /\(\s*([^()]+)\s*\)/.exec(seg.text);
      if (parenMatch?.[1]) {
        parsed.push(...parseShellCommands(parenMatch[1], depth + 1));
      }
    }
    for (const subst of extractCommandSubstitutions(seg.text)) {
      parsed.push(...parseShellCommands(subst, depth + 1));
    }
  }
  return parsed;
}

// src/guard/rules.ts
var DOWNLOADERS = /* @__PURE__ */ new Set([
  "curl",
  "wget",
  "iwr",
  "irm",
  "invoke-webrequest",
  "invoke-restmethod"
]);
var SHELL_SINKS = /* @__PURE__ */ new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "ksh",
  "pwsh",
  "powershell",
  "cmd",
  "python",
  "python3",
  "node",
  "iex",
  "invoke-expression"
]);
var PURE_TEXT_ECHO_COMMANDS = /* @__PURE__ */ new Set(["echo", "write-output", "printf"]);
var SEARCH_COMMANDS = /* @__PURE__ */ new Set(["grep", "rg", "select-string"]);
var GIT_GLOBAL_VALUE_FLAGS = /* @__PURE__ */ new Set([
  "-C",
  "-c",
  "--git-dir",
  "--work-tree",
  "--namespace",
  "--config-env"
]);
var SHELL_EXECUTABLES_SET = /* @__PURE__ */ new Set(["sh", "bash", "zsh", "dash", "ksh"]);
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
  if (exe === "rm") {
    return hasShortFlag(cmd.flags, "r") || hasAnyFlag(cmd.flags, ["--recursive"]);
  }
  if (exe === "remove-item" || exe === "ri") {
    return cmd.flags.some((f) => /^-r(ecurse)?(:(\$?true|1))?$/i.test(f) || f.toLowerCase() === "--recurse");
  }
  if (exe === "rd" || exe === "rmdir" || exe === "del" || exe === "erase") {
    return hasAnyFlag(cmd.flags, ["/s", "-r", "-recurse", "--recurse"]) || cmd.flags.some((f) => /^-r(ecurse)?(:(\$?true|1))?$/i.test(f));
  }
  return false;
}
function extractDeleteTargets(cmd) {
  const targets = [];
  for (const arg of cmd.args) {
    const pathParam = /^-(?:path|literalpath):(.+)$/i.exec(arg);
    if (pathParam?.[1]) {
      targets.push(pathParam[1]);
      continue;
    }
    if (arg.startsWith("-")) continue;
    if ((cmd.executable === "rd" || cmd.executable === "rmdir" || cmd.executable === "del" || cmd.executable === "erase") && /^\/([a-zA-Z?]{1,4})$/.test(arg)) {
      continue;
    }
    targets.push(arg);
  }
  return targets;
}
function parseGitSubcommand(args) {
  let i = 0;
  while (i < args.length) {
    const arg = args[i];
    if (GIT_GLOBAL_VALUE_FLAGS.has(arg)) {
      i += 2;
      continue;
    }
    if (/^--(git-dir|work-tree|namespace|config-env)=/.test(arg) || arg.startsWith("-")) {
      i++;
      continue;
    }
    const subcommand = arg.toLowerCase();
    const subArgs = args.slice(i + 1);
    const subFlags = [];
    const subPositionals = [];
    for (const a of subArgs) {
      if (a.startsWith("-")) subFlags.push(a);
      else subPositionals.push(a);
    }
    return { subcommand, subArgs, subFlags, subPositionals };
  }
  return null;
}
function checkForkBomb(commandLine) {
  if (!commandLine.includes("()")) return null;
  if (/:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:/.test(commandLine)) {
    return {
      decision: "deny",
      ruleId: "G003",
      summaryKey: "G003",
      detail: "fork bomb pattern detected"
    };
  }
  if (/([A-Za-z_][A-Za-z0-9_]{0,31})\(\)\s*\{\s*\1\s*\|\s*\1\s*&\s*\}\s*;\s*\1/.test(commandLine)) {
    return {
      decision: "deny",
      ruleId: "G003",
      summaryKey: "G003",
      detail: "recursive fork bomb pattern detected"
    };
  }
  return null;
}
function extractArgCandidatePaths(arg) {
  const candidates = [];
  const eqIdx = arg.indexOf("=");
  if (arg.startsWith("-") && eqIdx !== -1) {
    const val = arg.slice(eqIdx + 1).replace(/^@/, "");
    if (val) candidates.push(val);
    return candidates;
  }
  if (arg.startsWith("-d@")) {
    candidates.push(arg.slice(3));
    return candidates;
  }
  const atIdx = arg.indexOf("=@");
  if (atIdx !== -1) {
    candidates.push(arg.slice(atIdx + 2));
    return candidates;
  }
  if (!arg.startsWith("-")) {
    candidates.push(arg.replace(/^@/, ""));
  }
  return candidates;
}
function checkRedirectionTargets(cmd, ctx) {
  for (const redir of cmd.redirections) {
    const sens = isSensitivePath(redir, ctx);
    if (sens.matched) {
      return {
        decision: "force_ask",
        ruleId: "G103",
        summaryKey: "G103",
        detail: `redirection targets sensitive path (${sens.label ?? redir})`
      };
    }
    if (!isInsideAllowedWriteRoots(redir, ctx)) {
      return {
        decision: "force_ask",
        ruleId: "G106",
        summaryKey: "G106",
        detail: `redirection writes outside workspace/artifact roots (${redir})`
      };
    }
  }
  return null;
}
function checkSingleCommand(cmd, fullCommand, ctx) {
  const exe = cmd.executable;
  const redirMatch = checkRedirectionTargets(cmd, ctx);
  if (redirMatch) return redirMatch;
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
  if (exe === "git") {
    const gitParsed = parseGitSubcommand(cmd.args);
    if (gitParsed) {
      const { subcommand: sub, subFlags, subPositionals } = gitParsed;
      if (sub === "reset" && hasAnyFlag(subFlags, ["--hard"])) {
        return {
          decision: "force_ask",
          ruleId: "G101",
          summaryKey: "G101",
          detail: "git reset --hard discards uncommitted changes"
        };
      }
      if (sub === "clean" && (hasShortFlag(subFlags, "f") || hasAnyFlag(subFlags, ["--force"])) && !hasShortFlag(subFlags, "n") && !hasAnyFlag(subFlags, ["--dry-run"])) {
        return {
          decision: "force_ask",
          ruleId: "G101",
          summaryKey: "G101",
          detail: "git clean -f permanently removes untracked files"
        };
      }
      if (sub === "push" && (hasShortFlag(subFlags, "f") || hasAnyFlag(subFlags, ["--force"]) || subPositionals.some((p) => p.startsWith("+"))) && !hasAnyFlag(subFlags, ["--force-with-lease"])) {
        return {
          decision: "force_ask",
          ruleId: "G101",
          summaryKey: "G101",
          detail: "git push --force overwrites remote branch history"
        };
      }
      if ((sub === "checkout" || sub === "restore") && subPositionals.some((p) => p === "." || p === "./" || p === "*")) {
        return {
          decision: "force_ask",
          ruleId: "G101",
          summaryKey: "G101",
          detail: `git ${sub} . discards local working tree changes`
        };
      }
      if (sub === "branch" && subFlags.includes("-D") && subPositionals.some((p) => p === "main" || p === "master")) {
        return {
          decision: "force_ask",
          ruleId: "G101",
          summaryKey: "G101",
          detail: "git branch -D on primary branch"
        };
      }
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
  if (/\b(downloadstring|net\.webclient)\b/i.test(cmd.rawSegment) && cmd.pipedTo && SHELL_SINKS.has(cmd.pipedTo)) {
    return {
      decision: "force_ask",
      ruleId: "G102",
      summaryKey: "G102",
      detail: "remote WebClient download piped to PowerShell evaluator"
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
  const isEchoText = PURE_TEXT_ECHO_COMMANDS.has(exe) || exe === "git" && (parseGitSubcommand(cmd.args)?.subcommand === "commit" || parseGitSubcommand(cmd.args)?.subcommand === "log");
  if (!isEchoText) {
    let argsToInspect = cmd.args;
    if (SEARCH_COMMANDS.has(exe)) {
      const hasExplicitPatternFlag = hasAnyFlag(cmd.flags, ["-e", "--regexp", "-pattern"]);
      let skippedPattern = hasExplicitPatternFlag;
      argsToInspect = [];
      for (let i = 0; i < cmd.args.length; i++) {
        const a = cmd.args[i];
        if (a === "-e" || a === "--regexp" || a.toLowerCase() === "-pattern") {
          i++;
          continue;
        }
        if (!a.startsWith("-") && !skippedPattern) {
          skippedPattern = true;
          continue;
        }
        argsToInspect.push(a);
      }
    }
    for (const arg of argsToInspect) {
      for (const candidate of extractArgCandidatePaths(arg)) {
        const sens = isSensitivePath(candidate, ctx);
        if (sens.matched) {
          return {
            decision: "force_ask",
            ruleId: "G103",
            summaryKey: "G103",
            detail: `command accesses sensitive path (${sens.label ?? candidate})`
          };
        }
      }
    }
  }
  return null;
}
function evaluateCommand(commandLine, ctx, config) {
  const fork = checkForkBomb(commandLine);
  if (fork) {
    if (!config || !isSegmentAllowlisted(commandLine, fork.ruleId, config)) {
      return fork;
    }
    return null;
  }
  const commands = parseShellCommands(commandLine);
  let bestForceAsk = null;
  for (const cmd of commands) {
    const match = checkSingleCommand(cmd, commandLine, ctx);
    if (!match) continue;
    if (config && isSegmentAllowlisted(cmd.rawSegment, match.ruleId, config)) {
      continue;
    }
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
function resolveEffectiveDecision(match, config, env = process.env) {
  if (!match || config.mode === "off" || config.mode === "monitor") {
    return { decision: config.passDecision, ruleId: null, reason: null };
  }
  const decision = config.mode === "ask-only" ? "force_ask" : match.decision;
  return {
    decision,
    ruleId: match.ruleId,
    reason: formatDecisionReason(match, config, env)
  };
}

// src/snapshot/store.ts
import crypto from "node:crypto";
import fs4 from "node:fs";
import path4 from "node:path";

// src/log.ts
var MAX_LOG_BYTES = 5 * 1024 * 1024;

// src/snapshot/store.ts
var MAX_DIFF_BYTES = 10 * 1024 * 1024;
function getWorkspaceKey(workspaceRoot) {
  const canonical = fs4.existsSync(workspaceRoot) ? fs4.realpathSync(workspaceRoot) : workspaceRoot;
  const platform = /^[a-zA-Z]:[\\/]/.test(canonical) ? "win32" : inferPlatform({ cwd: canonical, workspacePaths: [canonical], homeDir: canonical });
  const norm = normalizeForCompare(canonical, platform);
  return crypto.createHash("sha1").update(norm).digest("hex").slice(0, 16);
}
function getSnapshotsRoot(dataDir) {
  return path4.join(dataDir, "snapshots");
}
function getBlobsRoot(dataDir) {
  return path4.join(getSnapshotsRoot(dataDir), "blobs");
}
function getBlobPath(dataDir, sha256) {
  return path4.join(getBlobsRoot(dataDir), sha256.slice(0, 2), sha256);
}
function isSafeRelativeChild(wsRoot, rel, checkSymlinks) {
  if (!rel || path4.isAbsolute(rel)) return null;
  const resolved = path4.resolve(wsRoot, rel);
  const back = path4.relative(wsRoot, resolved);
  if (!back || back === ".." || back.startsWith(`..${path4.sep}`) || path4.isAbsolute(back)) {
    return null;
  }
  if (checkSymlinks && fs4.existsSync(wsRoot)) {
    const realWs = fs4.realpathSync(wsRoot);
    const segments = back.split(path4.sep).filter(Boolean);
    let current = wsRoot;
    for (let i = 0; i < segments.length; i++) {
      current = path4.join(current, segments[i]);
      if (!fs4.existsSync(current)) break;
      try {
        const lst = fs4.lstatSync(current);
        if (lst.isSymbolicLink()) {
          return null;
        }
        if (i < segments.length - 1 && lst.isDirectory()) {
          const realCur = fs4.realpathSync(current);
          const relReal = path4.relative(realWs, realCur);
          if (relReal === ".." || relReal.startsWith(`..${path4.sep}`) || path4.isAbsolute(relReal)) {
            return null;
          }
        }
      } catch {
        return null;
      }
    }
  }
  return resolved;
}
function resolveSnapshotWorkspaceRoot(workspaceRoot, dataDir) {
  const start = path4.resolve(workspaceRoot);
  let cur = start;
  while (true) {
    const bucket = path4.join(getSnapshotsRoot(dataDir), getWorkspaceKey(cur));
    if (fs4.existsSync(bucket)) {
      return cur;
    }
    const parent = path4.dirname(cur);
    if (parent === cur) break;
    cur = parent;
  }
  return start;
}
function listSnapshots(workspaceRoot, dataDir) {
  const effectiveRoot = resolveSnapshotWorkspaceRoot(workspaceRoot, dataDir);
  const wsKey = getWorkspaceKey(effectiveRoot);
  const wsBucketDir = path4.join(getSnapshotsRoot(dataDir), wsKey);
  if (!fs4.existsSync(wsBucketDir)) return [];
  const out = [];
  for (const entry of fs4.readdirSync(wsBucketDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const snapDir = path4.join(wsBucketDir, entry.name);
    const manifestPath = path4.join(snapDir, "manifest.json");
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
function splitDiffLines(text) {
  const normalized = text.replace(/\r\n/g, "\n");
  const lines = normalized.split("\n");
  if (lines.length > 0 && lines[lines.length - 1] === "") {
    lines.pop();
  }
  return lines;
}
function computeDiffOps(beforeLines, afterLines) {
  const m = beforeLines.length;
  const n = afterLines.length;
  let prefix = 0;
  while (prefix < m && prefix < n && beforeLines[prefix] === afterLines[prefix]) {
    prefix++;
  }
  let suffix = 0;
  while (suffix < m - prefix && suffix < n - prefix && beforeLines[m - 1 - suffix] === afterLines[n - 1 - suffix]) {
    suffix++;
  }
  const ops = [];
  for (let i = 0; i < prefix; i++) {
    ops.push({ type: " ", line: beforeLines[i], oldIdx: i, newIdx: i });
  }
  const midM = m - prefix - suffix;
  const midN = n - prefix - suffix;
  if (midM > 0 || midN > 0) {
    if (midM * midN > 25e5) {
      for (let i = 0; i < midM; i++) {
        ops.push({ type: "-", line: beforeLines[prefix + i], oldIdx: prefix + i, newIdx: prefix });
      }
      for (let j = 0; j < midN; j++) {
        ops.push({ type: "+", line: afterLines[prefix + j], oldIdx: prefix + midM, newIdx: prefix + j });
      }
    } else {
      const cols = midN + 1;
      const dp = new Uint32Array((midM + 1) * cols);
      for (let i2 = midM - 1; i2 >= 0; i2--) {
        const bLine = beforeLines[prefix + i2];
        const row = i2 * cols;
        const nextRow = (i2 + 1) * cols;
        for (let j2 = midN - 1; j2 >= 0; j2--) {
          if (bLine === afterLines[prefix + j2]) {
            dp[row + j2] = dp[nextRow + j2 + 1] + 1;
          } else {
            const down = dp[nextRow + j2];
            const right = dp[row + j2 + 1];
            dp[row + j2] = down >= right ? down : right;
          }
        }
      }
      let i = 0;
      let j = 0;
      while (i < midM && j < midN) {
        if (beforeLines[prefix + i] === afterLines[prefix + j]) {
          ops.push({ type: " ", line: beforeLines[prefix + i], oldIdx: prefix + i, newIdx: prefix + j });
          i++;
          j++;
        } else if (dp[(i + 1) * cols + j] >= dp[i * cols + j + 1]) {
          ops.push({ type: "-", line: beforeLines[prefix + i], oldIdx: prefix + i, newIdx: prefix + j });
          i++;
        } else {
          ops.push({ type: "+", line: afterLines[prefix + j], oldIdx: prefix + i, newIdx: prefix + j });
          j++;
        }
      }
      while (i < midM) {
        ops.push({ type: "-", line: beforeLines[prefix + i], oldIdx: prefix + i, newIdx: prefix + j });
        i++;
      }
      while (j < midN) {
        ops.push({ type: "+", line: afterLines[prefix + j], oldIdx: prefix + i, newIdx: prefix + j });
        j++;
      }
    }
  }
  for (let k = 0; k < suffix; k++) {
    const oldIdx = m - suffix + k;
    const newIdx = n - suffix + k;
    ops.push({ type: " ", line: beforeLines[oldIdx], oldIdx, newIdx });
  }
  return ops;
}
function formatUnifiedHunks(beforeLines, afterLines, context = 3) {
  const ops = computeDiffOps(beforeLines, afterLines);
  const changedIndices = [];
  for (let i = 0; i < ops.length; i++) {
    if (ops[i].type !== " ") changedIndices.push(i);
  }
  if (changedIndices.length === 0) return [];
  const groups = [];
  let gStart = Math.max(0, changedIndices[0] - context);
  let gEnd = Math.min(ops.length - 1, changedIndices[0] + context);
  for (let k = 1; k < changedIndices.length; k++) {
    const idx = changedIndices[k];
    const nextStart = Math.max(0, idx - context);
    const nextEnd = Math.min(ops.length - 1, idx + context);
    if (nextStart <= gEnd + 1) {
      gEnd = nextEnd;
    } else {
      groups.push({ start: gStart, end: gEnd });
      gStart = nextStart;
      gEnd = nextEnd;
    }
  }
  groups.push({ start: gStart, end: gEnd });
  const out = [];
  for (const g of groups) {
    let oldCount = 0;
    let newCount = 0;
    let firstOld = -1;
    let firstNew = -1;
    const body = [];
    for (let i = g.start; i <= g.end; i++) {
      const op = ops[i];
      if (firstOld === -1) {
        firstOld = op.oldIdx;
        firstNew = op.newIdx;
      }
      if (op.type === " ") {
        oldCount++;
        newCount++;
      } else if (op.type === "-") {
        oldCount++;
      } else {
        newCount++;
      }
      body.push(`${op.type}${op.line}`);
    }
    const oldStart = oldCount === 0 ? firstOld : firstOld + 1;
    const newStart = newCount === 0 ? firstNew : firstNew + 1;
    out.push(`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`);
    out.push(...body);
  }
  return out;
}
function diffSnapshot(workspaceRoot, dataDir, snapshotId) {
  const wsRoot = resolveSnapshotWorkspaceRoot(workspaceRoot, dataDir);
  const snap = findSnapshot(wsRoot, dataDir, snapshotId);
  const sections = [];
  for (const entry of snap.files) {
    const absTarget = isSafeRelativeChild(wsRoot, entry.rel, true);
    if (!absTarget) continue;
    let beforeBuf = null;
    if (entry.existed && entry.sha256) {
      const blobPath = getBlobPath(dataDir, entry.sha256);
      if (fs4.existsSync(blobPath)) {
        beforeBuf = fs4.readFileSync(blobPath);
      }
    }
    let afterBuf = null;
    if (fs4.existsSync(absTarget)) {
      const lst = fs4.lstatSync(absTarget);
      if (lst.isFile() && !lst.isSymbolicLink()) {
        if (lst.size > MAX_DIFF_BYTES) {
          sections.push(`--- snapshot/${entry.rel}`);
          sections.push(`+++ workspace/${entry.rel}`);
          sections.push(`[File too large to diff: ${lst.size} bytes > ${MAX_DIFF_BYTES}]`);
          continue;
        }
        afterBuf = fs4.readFileSync(absTarget);
      }
    }
    if (beforeBuf && afterBuf && beforeBuf.equals(afterBuf)) continue;
    if (!beforeBuf && !afterBuf) continue;
    sections.push(`--- snapshot/${entry.rel}`);
    sections.push(`+++ workspace/${entry.rel}`);
    if (beforeBuf && isProbablyBinary(beforeBuf) || afterBuf && isProbablyBinary(afterBuf)) {
      sections.push(`Binary file differs (before=${beforeBuf?.length ?? 0}B, after=${afterBuf?.length ?? 0}B)`);
      continue;
    }
    const beforeLines = beforeBuf ? splitDiffLines(beforeBuf.toString("utf8")) : [];
    const afterLines = afterBuf ? splitDiffLines(afterBuf.toString("utf8")) : [];
    const hunks = formatUnifiedHunks(beforeLines, afterLines, 3);
    if (hunks.length === 0) {
      sections.push("[Line-ending or trailing-newline difference only]");
    } else {
      sections.push(...hunks);
    }
  }
  return sections.length > 0 ? sections.join("\n") : "No differences between snapshot and current workspace.";
}

// src/mcp/core.ts
var SUPPORTED_PROTOCOL_VERSIONS = /* @__PURE__ */ new Set([
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05"
]);
var DEFAULT_PROTOCOL_VERSION = "2025-03-26";
var MAX_MCP_BODY_BYTES = 16 * 1024 * 1024;
var MCP_TOOLS = [
  {
    name: "agy_guard_check",
    description: "Dry-run evaluate a shell command against agy-guard rules without executing it.",
    inputSchema: {
      type: "object",
      properties: {
        command: { type: "string", description: "Shell command line to evaluate." },
        cwd: { type: "string", description: "Optional workspace directory." }
      },
      required: ["command"]
    }
  },
  {
    name: "agy_guard_audit",
    description: "Run a read-only offline security audit on installed Antigravity plugins, hooks, MCP configs, rules, and skills.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Optional specific plugin/repo path to audit." },
        cwd: { type: "string", description: "Optional workspace root to include .agents/." },
        format: {
          type: "string",
          enum: ["table", "json", "md"],
          description: "Output format (default: json)."
        }
      }
    }
  },
  {
    name: "agy_guard_snapshots",
    description: "List pre-write/pre-delete local file snapshots for a workspace.",
    inputSchema: {
      type: "object",
      properties: {
        cwd: { type: "string", description: "Workspace root path." }
      }
    }
  },
  {
    name: "agy_guard_diff",
    description: "Show line diff between a recorded snapshot and current workspace files.",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string", description: "Snapshot ID from agy_guard_snapshots." },
        cwd: { type: "string", description: "Workspace root path." }
      },
      required: ["id"]
    }
  }
];
function handleToolCall(name, args, runtime = {}) {
  const env = runtime.env ?? process.env;
  const homeDir = runtime.homeDir ?? resolveHomeDir(env);
  const dataDir = runtime.dataDir ?? resolveDataDir(env, homeDir);
  const cwd = path5.resolve(
    typeof args.cwd === "string" && args.cwd.trim() ? args.cwd : runtime.cwd ?? process.cwd()
  );
  if (name === "agy_guard_check") {
    const command = typeof args.command === "string" ? args.command.trim() : "";
    if (!command) {
      return { text: "Missing required argument: command", isError: true };
    }
    const ctx = { cwd, workspacePaths: [cwd], homeDir };
    const config = loadConfig([cwd], dataDir);
    const match = config.mode === "off" ? null : evaluateCommand(command, ctx, config);
    const result = resolveEffectiveDecision(match, config, env);
    return { text: JSON.stringify(result, null, 2) };
  }
  if (name === "agy_guard_audit") {
    const targetPath = typeof args.path === "string" && args.path.trim() ? args.path : void 0;
    const fmt = args.format === "table" || args.format === "md" ? args.format : "json";
    const report = runAudit({ path: targetPath, workspacePath: cwd, homeDir });
    return { text: formatAuditReport(report, fmt, false) };
  }
  if (name === "agy_guard_snapshots") {
    const snaps = listSnapshots(cwd, dataDir).map((s) => ({
      id: s.id,
      createdAt: s.createdAt,
      toolName: s.toolName,
      command: s.command,
      files: s.files.length
    }));
    return { text: JSON.stringify(snaps, null, 2) };
  }
  if (name === "agy_guard_diff") {
    const id = typeof args.id === "string" ? args.id.trim() : "";
    if (!id) {
      return { text: "Missing required argument: id", isError: true };
    }
    try {
      return { text: diffSnapshot(cwd, dataDir, id) };
    } catch (err) {
      return { text: String(err), isError: true };
    }
  }
  return { text: `Unknown tool "${name}".`, isError: true };
}
function processJsonRpcRequest(req, runtime = {}) {
  const method = req.method ?? "";
  const id = req.id ?? null;
  if (req.id === void 0 && method.startsWith("notifications/")) {
    return null;
  }
  if (method === "initialize") {
    const clientVersion = typeof req.params?.protocolVersion === "string" ? req.params.protocolVersion : "";
    const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.has(clientVersion) ? clientVersion : DEFAULT_PROTOCOL_VERSION;
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "agy-guard", version: "0.1.0" }
      }
    };
  }
  if (method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }
  if (method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: MCP_TOOLS }
    };
  }
  if (method === "tools/call") {
    const params = req.params ?? {};
    const toolName = typeof params.name === "string" ? params.name : "";
    const toolArgs = params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments) ? params.arguments : {};
    const out = handleToolCall(toolName, toolArgs, runtime);
    return {
      jsonrpc: "2.0",
      id,
      result: {
        content: [{ type: "text", text: out.text }],
        isError: Boolean(out.isError)
      }
    };
  }
  if (req.id === void 0) return null;
  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${method}` }
  };
}
function findHeaderSeparator(buf) {
  const crlf = buf.indexOf("\r\n\r\n");
  const lf = buf.indexOf("\n\n");
  if (crlf !== -1 && (lf === -1 || crlf < lf)) {
    return { idx: crlf, len: 4 };
  }
  if (lf !== -1) {
    return { idx: lf, len: 2 };
  }
  return { idx: -1, len: 0 };
}
function startMcpStdioLoop(stdin = process.stdin, stdout = process.stdout, runtime = {}, exitOnClose = true) {
  let buffer = Buffer.alloc(0);
  const sendMessage = (msg, useContentLength) => {
    const json = JSON.stringify(msg);
    try {
      if (useContentLength) {
        const len = Buffer.byteLength(json, "utf8");
        stdout.write(`Content-Length: ${len}\r
\r
${json}`);
      } else {
        stdout.write(`${json}
`);
      }
    } catch {
    }
  };
  const handlePayload = (rawJson, useContentLength) => {
    const trimmed = rawJson.trim();
    if (!trimmed) return;
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) {
        const responses = [];
        for (const item of parsed) {
          if (item && typeof item === "object") {
            const resp = processJsonRpcRequest(item, runtime);
            if (resp) responses.push(resp);
          }
        }
        if (responses.length > 0) sendMessage(responses, useContentLength);
      } else if (parsed && typeof parsed === "object") {
        const resp = processJsonRpcRequest(parsed, runtime);
        if (resp) sendMessage(resp, useContentLength);
      } else {
        sendMessage(
          { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request" } },
          useContentLength
        );
      }
    } catch {
      sendMessage(
        { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } },
        useContentLength
      );
    }
  };
  if (exitOnClose) {
    stdout.on("error", () => process.exit(0));
    stdin.on("end", () => process.exit(0));
  }
  stdin.on("data", (chunk) => {
    const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
    buffer = Buffer.concat([buffer, buf]);
    while (buffer.length > 0) {
      let offset = 0;
      while (offset < buffer.length && (buffer[offset] === 13 || buffer[offset] === 10)) {
        offset++;
      }
      if (offset > 0) {
        buffer = buffer.subarray(offset);
      }
      if (buffer.length === 0) break;
      const headPreview = buffer.subarray(0, Math.min(buffer.length, 512)).toString("latin1");
      const looksLikeHeaders = /^(?:content-length|content-type|[a-z][a-z0-9-]+)\s*:/i.test(headPreview);
      if (looksLikeHeaders) {
        const sep = findHeaderSeparator(buffer);
        if (sep.idx === -1) {
          if (buffer.length > 8192) {
            sendMessage(
              { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Header too large" } },
              true
            );
            buffer = Buffer.alloc(0);
          }
          break;
        }
        const headerText = buffer.subarray(0, sep.idx).toString("latin1");
        const m = /(?:^|\r?\n)content-length:\s*(\d+)/i.exec(headerText);
        if (!m) {
          buffer = buffer.subarray(sep.idx + sep.len);
          sendMessage(
            { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Missing Content-Length" } },
            true
          );
          continue;
        }
        const contentLen = Number.parseInt(m[1], 10);
        if (!Number.isFinite(contentLen) || contentLen < 0 || contentLen > MAX_MCP_BODY_BYTES) {
          buffer = Buffer.alloc(0);
          sendMessage(
            { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Content-Length" } },
            true
          );
          break;
        }
        const bodyStart = sep.idx + sep.len;
        if (buffer.length < bodyStart + contentLen) break;
        const body = buffer.subarray(bodyStart, bodyStart + contentLen).toString("utf8");
        buffer = buffer.subarray(bodyStart + contentLen);
        handlePayload(body, true);
      } else {
        const nlIdx = buffer.indexOf("\n");
        if (nlIdx === -1) {
          if (buffer.length > MAX_MCP_BODY_BYTES) {
            buffer = Buffer.alloc(0);
            sendMessage(
              { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Frame too large" } },
              false
            );
          }
          break;
        }
        const line = buffer.subarray(0, nlIdx).toString("utf8");
        buffer = buffer.subarray(nlIdx + 1);
        handlePayload(line, false);
      }
    }
  });
}

// src/mcp/server.ts
startMcpStdioLoop();
