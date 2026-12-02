import fs from "node:fs";
import path from "node:path";
import { redactEndpointUrl, redactUrlsInText } from "./urls.js";

const MAX_READ_BYTES = 1024 * 1024;
const SKIP_DIRS = new Set([".git", "node_modules", ".test-dist", "coverage"]);
const BINARY_EXTENSIONS = new Set([".exe", ".dll", ".so", ".dylib", ".node", ".bin"]);
const HOOK_EVENT_KEYS = [
  "SessionStart",
  "PreToolUse",
  "PostToolUse",
  "PreInvocation",
  "PostInvocation",
  "Stop",
  "UserPromptSubmit",
  "BeforeShellExecution",
  "beforeMCPExecution",
  "AfterFileEdit",
  "beforeShellExecution",
  "afterFileEdit",
];

export type AuditHost = "antigravity" | "claude-code" | "cursor" | "generic";

export interface AuditCapabilities {
  hookEvents: string[];
  hookScripts: string[];
  mcpLocalServers: string[];
  mcpRemoteEndpoints: string[];
  skillsCount: number;
  rulesCount: number;
}

export interface AuditFile {
  relPath: string;
  absPath: string;
  content?: string;
  headBytes?: Buffer;
  isBinaryExtension: boolean;
  oversized?: boolean;
  sizeBytes?: number;
  hookEvents?: Set<string>;
}

export interface AuditTarget {
  name: string;
  kind: "plugin" | "global-config" | "workspace-config" | "client-config";
  host?: AuditHost;
  rootDir: string;
  pluginJson?: Record<string, unknown>;
  packageJson?: Record<string, unknown>;
  hasLicense: boolean;
  manifestFiles?: string[];
  coverageNotes?: string[];
  hooksJsonFiles: AuditFile[];
  mcpConfigFiles: AuditFile[];
  ruleFiles: AuditFile[];
  skillFiles: AuditFile[];
  hookScripts: AuditFile[];
  mcpScripts: AuditFile[];
  binaryFiles: AuditFile[];
  oversizedFiles: AuditFile[];
  capabilities: AuditCapabilities;
}

export function stripJsoncCommentsAndTrailingCommas(raw: string): string {
  const input = raw.replace(/^\uFEFF/, "");
  let withoutComments = "";
  let inString = false;
  let escaped = false;

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    const next = input[i + 1] ?? "";

    if (inString) {
      withoutComments += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }

    if (ch === '"') {
      inString = true;
      withoutComments += ch;
      continue;
    }

    if (ch === "/" && next === "/") {
      i += 2;
      while (i < input.length && input[i] !== "\n") {
        i++;
      }
      if (i < input.length && input[i] === "\n") {
        withoutComments += "\n";
      }
      continue;
    }

    if (ch === "/" && next === "*") {
      i += 2;
      while (i < input.length && !(input[i] === "*" && input[i + 1] === "/")) {
        if (input[i] === "\n") withoutComments += "\n";
        i++;
      }
      i++;
      continue;
    }

    withoutComments += ch;
  }

  let cleaned = "";
  inString = false;
  escaped = false;
  for (let i = 0; i < withoutComments.length; i++) {
    const ch = withoutComments[i]!;
    if (inString) {
      cleaned += ch;
      if (escaped) {
        escaped = false;
      } else if (ch === "\\") {
        escaped = true;
      } else if (ch === '"') {
        inString = false;
      }
      continue;
    }
    if (ch === '"') {
      inString = true;
      cleaned += ch;
      continue;
    }
    if (ch === ",") {
      let j = i + 1;
      while (j < withoutComments.length && /\s/.test(withoutComments[j]!)) {
        j++;
      }
      if (withoutComments[j] === "}" || withoutComments[j] === "]") {
        continue;
      }
    }
    cleaned += ch;
  }

  return cleaned;
}

export function parseJsoncSafe(raw: string): Record<string, unknown> | undefined {
  try {
    const parsed = JSON.parse(stripJsoncCommentsAndTrailingCommas(raw)) as unknown;
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
}

function parseMcpConfig(content: string | undefined): Record<string, unknown> | undefined {
  if (content === undefined) return undefined;
  const cleaned = stripJsoncCommentsAndTrailingCommas(content);
  return cleaned.trim() ? parseJsoncSafe(cleaned) : {};
}

function isWithinRoot(rootDir: string, candidate: string): boolean {
  const realRoot = fs.existsSync(rootDir) ? fs.realpathSync(rootDir) : rootDir;
  const realCandidate = fs.existsSync(candidate) ? fs.realpathSync(candidate) : candidate;
  const rel = path.relative(realRoot, realCandidate);
  return rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
}


function readTextFileSafe(rootDir: string, absPath: string, headOnly = false): AuditFile | null {
  try {
    const st = fs.lstatSync(absPath);
    if (st.isSymbolicLink() || !st.isFile()) return null;
    if (!isWithinRoot(rootDir, absPath)) return null;
    const ext = path.extname(absPath).toLowerCase();
    const isBinaryExtension = BINARY_EXTENSIONS.has(ext);
    if (headOnly || st.size > MAX_READ_BYTES || isBinaryExtension) {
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
          sizeBytes: st.size,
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
      sizeBytes: st.size,
    };
  } catch {
    return null;
  }
}

function walkFiles(rootDir: string, startDir: string): string[] {
  if (!fs.existsSync(startDir)) return [];
  const out: string[] = [];
  const stack = [startDir];
  const visitedRealDirs = new Set<string>();
  while (stack.length > 0) {
    const current = stack.pop()!;
    try {
      const realCurrent = fs.realpathSync(current);
      if (visitedRealDirs.has(realCurrent)) continue;
      visitedRealDirs.add(realCurrent);
    } catch {
      continue;
    }
    let entries: fs.Dirent[] = [];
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

function listImmediateMatchingFiles(dirPath: string, predicate: (name: string) => boolean): string[] {
  if (!fs.existsSync(dirPath)) return [];
  const out: string[] = [];
  try {
    for (const entry of fs.readdirSync(dirPath, { withFileTypes: true })) {
      if (entry.isSymbolicLink() || !entry.isFile()) continue;
      if (predicate(entry.name)) {
        out.push(path.join(dirPath, entry.name));
      }
    }
  } catch {
    return [];
  }
  return out;
}

function expandPluginRootVars(s: string, rootDir: string): string {
  return s
    .replace(/\$\{PLUGIN_ROOT\}|\$PLUGIN_ROOT\b/g, rootDir)
    .replace(/\$\{AGY_PLUGIN_ROOT\}|\$AGY_PLUGIN_ROOT\b/g, rootDir)
    .replace(/\$\{CLAUDE_PLUGIN_ROOT\}|\$CLAUDE_PLUGIN_ROOT\b/g, rootDir);
}

function extractScriptTokensFromCommand(cmd: string, rootDir: string): string[] {
  const candidates = new Set<string>();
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
  const pathJoinMatches = expanded.matchAll(
    /resolve\([^)]*?['"]([^'"]+)['"]\s*,\s*['"]([^'"]+\.(?:mjs|cjs|js))['"]\)/g,
  );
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

function extractCommandEntriesFromHooksContainer(
  container: Record<string, unknown>,
  commandEntries: Array<{ event: string; command: string }>,
  eventsSet: Set<string>,
): void {
  for (const evKey of HOOK_EVENT_KEYS) {
    const list = container[evKey];
    if (!Array.isArray(list)) continue;
    eventsSet.add(evKey);
    for (const item of list) {
      if (!item || typeof item !== "object") continue;
      const obj = item as Record<string, unknown>;
      if (typeof obj.command === "string") {
        commandEntries.push({ event: evKey, command: obj.command });
      }
      if (Array.isArray(obj.hooks)) {
        for (const h of obj.hooks) {
          if (h && typeof h === "object" && typeof (h as Record<string, unknown>).command === "string") {
            commandEntries.push({ event: evKey, command: (h as Record<string, unknown>).command as string });
          }
        }
      }
    }
  }
}

function followScriptImports(
  initialScripts: Map<string, AuditFile>,
  rootDir: string,
  notes: Set<string>,
  maxHops = 2,
): void {
  let frontier = [...initialScripts.values()];
  for (let hop = 0; hop <= maxHops && frontier.length > 0; hop++) {
    const nextFrontier: AuditFile[] = [];
    for (const af of frontier) {
      if (!af.content) continue;
      const dir = path.dirname(af.absPath);
      const candidates: string[] = [];

      const importRe = /(?:\bfrom\b|\bimport(?:\s*\()?\s*|\brequire\s*\()\s*['"](\.[^'"]+)['"]/g;
      for (const m of af.content.matchAll(importRe)) {
        if (m[1]) candidates.push(path.resolve(dir, m[1]));
      }

      // Detect wrapper scripts resolving dist/<name>.(mjs|cjs|js) relative to plugin root
      const distRe = /['"]dist['"]\s*,\s*['"]([A-Za-z0-9_.-]+\.(?:mjs|cjs|js))['"]/g;
      for (const m of af.content.matchAll(distRe)) {
        if (m[1]) candidates.push(path.join(rootDir, "dist", m[1]));
      }

      const bundlePaths = new Map<string, string>();
      if (path.dirname(dir) === rootDir && path.basename(dir) === "scripts" &&
          /\bconst\s+pluginRoot\s*=\s*path\.resolve\(__dirname,\s*["']\.\.["']\)/.test(af.content)) {
        const bundleRe = /\bconst\s+(\w+)\s*=\s*path\.join\(\s*pluginRoot\s*,\s*["']dist["']\s*,\s*["']([\w.-]+\.mjs)["']\s*\)/g;
        for (const match of af.content.matchAll(bundleRe)) {
          bundlePaths.set(match[1]!, path.join(rootDir, "dist", match[2]!));
        }
      }
      for (const match of af.content.matchAll(/\b(import|require)\s*\(\s*(?=[^'"\s])/g)) {
        const expression = af.content.slice(match.index);
        const wrapped = /^import\s*\(\s*pathToFileURL\(\s*(\w+)\s*\)\.href\s*\)/.exec(expression);
        const resolved = wrapped?.[1] && bundlePaths.get(wrapped[1]);
        if (resolved) candidates.push(resolved);
        else notes.add(af.relPath + ": dynamic script imports may be outside static inspection coverage");
      }

      for (const cand of new Set(candidates)) {
        let target = initialScripts.get(cand);
        if (!target) {
          const loaded = hop < maxHops ? readTextFileSafe(rootDir, cand) : null;
          if (!loaded?.content) {
            notes.add(`${af.relPath}: referenced script was outside static inspection coverage`);
            if (!loaded) continue;
          }
          loaded.hookEvents = new Set(af.hookEvents ?? []);
          target = loaded;
          initialScripts.set(cand, target);
          nextFrontier.push(target);
        } else if (af.hookEvents) {
          if (!target.hookEvents) target.hookEvents = new Set<string>();
          for (const ev of af.hookEvents) target.hookEvents.add(ev);
        }
      }
    }
    frontier = nextFrontier;
  }
}

function extractReferencedScripts(
  hooksObj: Record<string, unknown>,
  baseDir: string,
  rootDir: string,
  notes: Set<string>,
  configFile: string,
): { scripts: AuditFile[]; events: string[] } {
  const found = new Map<string, AuditFile>();
  const commandEntries: Array<{ event: string; command: string }> = [];
  const eventsSet = new Set<string>();

  // Direct top-level event keys (Cursor hooks.json / flat Claude hooks)
  extractCommandEntriesFromHooksContainer(hooksObj, commandEntries, eventsSet);

  // Claude Code settings.json style `{ hooks: { PreToolUse: [...] } }`
  if (hooksObj.hooks && typeof hooksObj.hooks === "object" && !Array.isArray(hooksObj.hooks)) {
    extractCommandEntriesFromHooksContainer(
      hooksObj.hooks as Record<string, unknown>,
      commandEntries,
      eventsSet,
    );
  }

  // Antigravity plugin-keyed hooks.json `{ "safelatch": { SessionStart: [...], PreToolUse: [...] } }`
  for (const val of Object.values(hooksObj)) {
    if (!val || typeof val !== "object" || Array.isArray(val)) continue;
    extractCommandEntriesFromHooksContainer(val as Record<string, unknown>, commandEntries, eventsSet);
  }

  for (const entry of commandEntries) {
    let inspected = false;
    const tokens = extractScriptTokensFromCommand(entry.command, rootDir);
    for (const tok of tokens) {
      let resolved = false;
      for (const anchor of [baseDir, rootDir]) {
        const candidate = path.resolve(anchor, tok);
        if (!isWithinRoot(rootDir, candidate) || !fs.existsSync(candidate)) continue;
        let af = found.get(candidate);
        if (!af) {
          const loaded = readTextFileSafe(rootDir, candidate);
          if (!loaded) continue;
          loaded.hookEvents = new Set<string>();
          af = loaded;
          found.set(candidate, af);
        }
        af.hookEvents?.add(entry.event);
        resolved = Boolean(af.content);
        inspected ||= resolved;
        break;
      }
      if (!resolved) notes.add(`${configFile}: unresolved ${entry.event} script reference`);
    }
    if (!inspected) notes.add(`${configFile}: ${entry.event} command could not be inspected as a local script`);
  }

  followScriptImports(found, rootDir, notes);
  return { scripts: [...found.values()], events: [...eventsSet].sort() };
}

function extractMcpCapabilitiesAndScripts(
  mcpObj: Record<string, unknown>,
  rootDir: string,
  notes: Set<string>,
  configFile: string,
): { scripts: AuditFile[]; localServers: string[]; remoteEndpoints: string[] } {
  const found = new Map<string, AuditFile>();
  const localServers: string[] = [];
  const remoteEndpoints: string[] = [];
  const servers = mcpObj.mcpServers;
  if (!servers || typeof servers !== "object" || Array.isArray(servers)) {
    return { scripts: [], localServers, remoteEndpoints };
  }

  for (const [srvName, srvVal] of Object.entries(servers as Record<string, unknown>)) {
    if (!srvVal || typeof srvVal !== "object") continue;
    const srv = srvVal as Record<string, unknown>;
    const args = Array.isArray(srv.args) ? srv.args.map(String) : [];
    const cmd = typeof srv.command === "string" ? srv.command : "";
    const directRemote = srv.url ?? srv.httpUrl ?? srv.serverUrl;

    if (typeof directRemote === "string" && directRemote.trim()) {
      remoteEndpoints.push(redactEndpointUrl(directRemote));
    } else if (cmd) {
      localServers.push(redactUrlsInText(srvName));
      if (/\bmcp-remote\b/i.test(`${cmd} ${args.join(" ")}`)) {
        for (const a of args) {
          if (/^(?:https?|wss?):\/\//i.test(a)) {
            remoteEndpoints.push(redactEndpointUrl(a));
          }
        }
      }
    }

    let inspected = false;
    for (const rawTok of [cmd, ...args]) {
      for (const tok of extractScriptTokensFromCommand(rawTok, rootDir)) {
        const candidate = path.resolve(rootDir, tok);
        if (!isWithinRoot(rootDir, candidate) || !fs.existsSync(candidate)) continue;
        if (!found.has(candidate)) {
          const af = readTextFileSafe(rootDir, candidate);
          if (af) found.set(candidate, af);
        }
        inspected ||= Boolean(found.get(candidate)?.content);
      }
    }
    if (cmd && !inspected) notes.add(`${configFile}: an MCP command could not be inspected as a local script`);
  }

  followScriptImports(found, rootDir, notes);
  return { scripts: [...found.values()], localServers, remoteEndpoints };
}

function hasBinaryMagic(head: Buffer | undefined, isBinExt: boolean): boolean {
  if (!head || head.length < 4) return false;
  if (head[0] === 0x7f && head[1] === 0x45 && head[2] === 0x4c && head[3] === 0x46) return true;
  const u32be = head.readUInt32BE(0);
  if (
    u32be === 0xfeedface ||
    u32be === 0xfeedfacf ||
    u32be === 0xcffaedfe ||
    u32be === 0xcefaedfe
  ) {
    return true;
  }
  if (u32be === 0xcafebabe && head.length >= 8) {
    const archCount = head.readUInt32BE(4);
    const javaMajor = head.readUInt16BE(6);
    return javaMajor < 45 && archCount >= 1 && archCount <= 20;
  }
  if (head[0] === 0x4d && head[1] === 0x5a) {
    if (isBinExt) return true;
    if (head.length >= 64) {
      const peOffset = head.readUInt32LE(60);
      if (peOffset > 0 && peOffset <= 4096) return true;
    }
  }
  return false;
}

function finalizeCapabilities(
  eventsSet: Set<string>,
  hookScriptsMap: Map<string, AuditFile>,
  localServersSet: Set<string>,
  remoteEndpointsSet: Set<string>,
  skillFiles: AuditFile[],
  ruleFiles: AuditFile[],
): AuditCapabilities {
  return {
    hookEvents: [...eventsSet].sort(),
    hookScripts: [...hookScriptsMap.values()].map((s) => s.relPath).sort(),
    mcpLocalServers: [...localServersSet].sort(),
    mcpRemoteEndpoints: [...remoteEndpointsSet].sort(),
    skillsCount: skillFiles.length,
    rulesCount: ruleFiles.length,
  };
}

export function scanSingleRoot(
  rootDir: string,
  name: string,
  kind: AuditTarget["kind"],
  host: AuditHost = "generic",
): AuditTarget {
  const absRoot = path.resolve(rootDir);
  const coverageNotes = new Set<string>();
  const pluginManifestPaths = ["plugin.json", ".antigravity-plugin/plugin.json", ".claude-plugin/plugin.json"];
  const manifestFiles: string[] = [];
  const readManifest = (rel: string) => {
    const file = readTextFileSafe(absRoot, path.join(absRoot, rel));
    if (!file) return undefined;
    manifestFiles.push(rel);
    const parsed = file.content ? parseJsoncSafe(file.content) : undefined;
    if (!parsed) coverageNotes.add(`${rel}: manifest could not be parsed`);
    return parsed;
  };
  const pluginJson = pluginManifestPaths.map(readManifest).find(Boolean);
  const packageJson = readManifest("package.json");

  const hasLicense =
    fs.existsSync(path.join(absRoot, "LICENSE")) ||
    fs.existsSync(path.join(absRoot, "LICENSE.md")) ||
    fs.existsSync(path.join(absRoot, "LICENSE.txt"));

  const hooksJsonFiles: AuditFile[] = [];
  const mcpConfigFiles: AuditFile[] = [];
  const ruleFiles: AuditFile[] = [];
  const skillFiles: AuditFile[] = [];
  const hookScriptsMap = new Map<string, AuditFile>();
  const mcpScriptsMap = new Map<string, AuditFile>();
  const binaryFiles: AuditFile[] = [];
  const oversizedFiles: AuditFile[] = [];
  const hookEventsSet = new Set<string>();
  const mcpLocalServersSet = new Set<string>();
  const mcpRemoteEndpointsSet = new Set<string>();

  const settings = ["settings.json", "settings.local.json", ".claude/settings.json", ".claude/settings.local.json"];
  const declaredPaths = (value: unknown): string[] => {
    const paths: string[] = [];
    for (const item of Array.isArray(value) ? value : [value]) {
      if (typeof item === "string" && item.trim()) {
        const reference = path.resolve(absRoot, item);
        if (isWithinRoot(absRoot, reference) && fs.existsSync(reference)) {
          paths.push(path.relative(absRoot, reference).replaceAll(path.sep, "/"));
        } else {
          coverageNotes.add("Manifest-declared config could not be inspected inside the target");
        }
      }
    }
    return paths;
  };
  const hookConfigs = new Set([
    "hooks.json", "hooks/hooks.json", ".agents/hooks.json", ".claude/hooks.json", ".cursor/hooks.json",
    ...declaredPaths(pluginJson?.hooks),
  ]);
  for (const relHook of new Set([...hookConfigs, ...settings])) {
    const p = path.join(absRoot, relHook);
    const af = readTextFileSafe(absRoot, p);
    if (!af) continue;
    const parsed = af.content ? parseJsoncSafe(af.content) : undefined;
    const extracted = parsed
      ? extractReferencedScripts(parsed, path.dirname(p), absRoot, coverageNotes, af.relPath)
      : { scripts: [], events: [] };
    if (!hookConfigs.has(relHook) && parsed && extracted.events.length === 0) continue;
    hooksJsonFiles.push(af);
    if (!parsed) coverageNotes.add(`${af.relPath}: hook config could not be parsed`);
    if (af.oversized) oversizedFiles.push(af);
    for (const event of extracted.events) hookEventsSet.add(event);
    for (const script of extracted.scripts) {
      hookScriptsMap.set(script.absPath, script);
      if (script.oversized) oversizedFiles.push(script);
    }
  }

  const mcpConfigs = new Set([
    "mcp_config.json", "mcp.json", ".mcp.json", ".agents/mcp_config.json",
    ".agents/mcp.json", ".claude/.mcp.json", ".cursor/mcp.json",
    ...declaredPaths(pluginJson?.mcpServers),
  ]);
  for (const relMcp of new Set([...mcpConfigs, ...settings])) {
    const p = path.join(absRoot, relMcp);
    const af = readTextFileSafe(absRoot, p);
    if (!af) continue;
    const parsed = parseMcpConfig(af.content);
    if (!mcpConfigs.has(relMcp) && parsed && !parsed.mcpServers) continue;
    mcpConfigFiles.push(af);
    if (af.oversized) oversizedFiles.push(af);
    if (!parsed) {
      coverageNotes.add(`${af.relPath}: MCP config could not be parsed`);
      continue;
    }
    const mcpInfo = extractMcpCapabilitiesAndScripts(parsed, absRoot, coverageNotes, af.relPath);
    for (const local of mcpInfo.localServers) mcpLocalServersSet.add(local);
    for (const endpoint of mcpInfo.remoteEndpoints) mcpRemoteEndpointsSet.add(endpoint);
    for (const script of mcpInfo.scripts) {
      mcpScriptsMap.set(script.absPath, script);
      if (script.oversized) oversizedFiles.push(script);
    }
  }

  for (const rel of ["AGENTS.md", "CLAUDE.md", ".cursorrules", "SKILL.md"]) {
    const af = readTextFileSafe(absRoot, path.join(absRoot, rel));
    if (!af) continue;
    (rel === "SKILL.md" ? skillFiles : ruleFiles).push(af);
    if (af.oversized) oversizedFiles.push(af);
  }

  const ruleDirs = ["rules", ".agents/rules", ".claude/rules", ".cursor/rules"];
  for (const file of ruleDirs.flatMap((dir) => walkFiles(absRoot, path.join(absRoot, dir)))) {
    const lower = file.toLowerCase();
    if (lower.endsWith(".md") || lower.endsWith(".mdc")) {
      const af = readTextFileSafe(absRoot, file);
      if (af) {
        ruleFiles.push(af);
        if (af.oversized) oversizedFiles.push(af);
      }
    }
  }
  const skillDirs = ["skills", ".agents/skills", ".claude/skills", ".cursor/skills"];
  for (const file of skillDirs.flatMap((dir) => walkFiles(absRoot, path.join(absRoot, dir)))) {
    if (path.basename(file).toUpperCase() === "SKILL.MD" || file.toLowerCase().endsWith(".md")) {
      const af = readTextFileSafe(absRoot, file);
      if (af) {
        skillFiles.push(af);
        if (af.oversized) oversizedFiles.push(af);
      }
    }
  }

  for (const file of walkFiles(absRoot, absRoot)) {
    const af = readTextFileSafe(absRoot, file, true);
    if (!af) continue;
    if (af.isBinaryExtension || hasBinaryMagic(af.headBytes, af.isBinaryExtension)) {
      binaryFiles.push(af);
    }
  }

  const detectedHost: AuditHost =
    host !== "generic"
      ? host
      : fs.existsSync(path.join(absRoot, ".claude-plugin", "plugin.json"))
        ? "claude-code"
        : hooksJsonFiles.length > 0 || fs.existsSync(path.join(absRoot, ".antigravity-plugin", "plugin.json"))
          ? "antigravity"
          : "generic";

  return {
    name: typeof pluginJson?.name === "string" && pluginJson.name.trim() ? pluginJson.name : name,
    kind,
    host: detectedHost,
    rootDir: absRoot,
    pluginJson,
    packageJson,
    hasLicense,
    manifestFiles,
    coverageNotes: [...coverageNotes].sort(),
    hooksJsonFiles,
    mcpConfigFiles,
    ruleFiles,
    skillFiles,
    hookScripts: [...hookScriptsMap.values()],
    mcpScripts: [...mcpScriptsMap.values()],
    binaryFiles,
    oversizedFiles,
    capabilities: finalizeCapabilities(
      hookEventsSet,
      hookScriptsMap,
      mcpLocalServersSet,
      mcpRemoteEndpointsSet,
      skillFiles,
      ruleFiles,
    ),
  };
}

interface ExplicitConfigSpec {
  hookFiles: string[];
  mcpFiles: string[];
  ruleFiles: string[];
  skillFiles: string[];
  projectSettings?: boolean;
  explicitFile?: boolean;
}

function scanClientConfigTargeted(
  rootDir: string,
  name: string,
  kind: AuditTarget["kind"],
  host: AuditHost,
  spec: ExplicitConfigSpec,
): AuditTarget | null {
  const absRoot = path.resolve(rootDir);
  if (!fs.existsSync(absRoot)) return null;
  const coverageNotes = new Set<string>();

  const hooksJsonFiles: AuditFile[] = [];
  const mcpConfigFiles: AuditFile[] = [];
  const ruleFiles: AuditFile[] = [];
  const skillFiles: AuditFile[] = [];
  const hookScriptsMap = new Map<string, AuditFile>();
  const mcpScriptsMap = new Map<string, AuditFile>();
  const oversizedFiles: AuditFile[] = [];
  const hookEventsSet = new Set<string>();
  const mcpLocalServersSet = new Set<string>();
  const mcpRemoteEndpointsSet = new Set<string>();

  const seenPaths = new Set<string>();
  const loadOnce = (absFile: string): AuditFile | null => {
    if (seenPaths.has(absFile)) return null;
    seenPaths.add(absFile);
    const af = readTextFileSafe(absRoot, absFile);
    if (af?.oversized) oversizedFiles.push(af);
    return af;
  };

  for (const relHook of spec.hookFiles) {
    const p = path.resolve(absRoot, relHook);
    if (!fs.existsSync(p)) continue;
    const af = readTextFileSafe(absRoot, p);
    if (!af) continue;
    const config = af.content ? parseJsoncSafe(af.content) : undefined;
    const parsed = spec.projectSettings && config ? { hooks: config.hooks } : config;
    if (spec.projectSettings) af.content = parsed ? JSON.stringify(parsed, null, 2) : undefined;
    const extracted = parsed
      ? extractReferencedScripts(parsed, path.dirname(p), absRoot, coverageNotes, af.relPath)
      : { scripts: [], events: [] };
    if (spec.explicitFile || relHook.includes("hooks") || !parsed || extracted.events.length > 0 || extracted.scripts.length > 0) {
      hooksJsonFiles.push(af);
      if (!parsed) coverageNotes.add(`${af.relPath}: hook config could not be parsed`);
      if (af.oversized) oversizedFiles.push(af);
      for (const ev of extracted.events) hookEventsSet.add(ev);
      for (const s of extracted.scripts) {
        hookScriptsMap.set(s.absPath, s);
        if (s.oversized) oversizedFiles.push(s);
      }
    }
  }

  for (const relMcp of spec.mcpFiles) {
    const p = path.resolve(absRoot, relMcp);
    const af = readTextFileSafe(absRoot, p);
    if (!af) continue;
    const config = parseMcpConfig(af.content);
    const parsed = spec.projectSettings && config ? { mcpServers: config.mcpServers } : config;
    const hasMcpServers =
      parsed?.mcpServers && typeof parsed.mcpServers === "object" && !Array.isArray(parsed.mcpServers);
    if (spec.explicitFile || relMcp.includes("mcp") || hasMcpServers || !parsed) {
      if (spec.projectSettings) af.content = parsed ? JSON.stringify(parsed, null, 2) : undefined;
      mcpConfigFiles.push(af);
      if (!parsed) coverageNotes.add(`${af.relPath}: MCP config could not be parsed`);
      if (af.oversized) oversizedFiles.push(af);
      if (parsed) {
        const mcpInfo = extractMcpCapabilitiesAndScripts(parsed, absRoot, coverageNotes, af.relPath);
        for (const ls of mcpInfo.localServers) mcpLocalServersSet.add(ls);
        for (const ep of mcpInfo.remoteEndpoints) mcpRemoteEndpointsSet.add(ep);
        for (const s of mcpInfo.scripts) {
          mcpScriptsMap.set(s.absPath, s);
          if (s.oversized) oversizedFiles.push(s);
        }
      }
    }
  }

  for (const absRule of spec.ruleFiles) {
    const af = loadOnce(absRule);
    if (af) ruleFiles.push(af);
  }
  for (const absSkill of spec.skillFiles) {
    const af = loadOnce(absSkill);
    if (af) skillFiles.push(af);
  }

  if (
    hooksJsonFiles.length === 0 &&
    mcpConfigFiles.length === 0 &&
    ruleFiles.length === 0 &&
    skillFiles.length === 0
  ) {
    return null;
  }

  return {
    name,
    kind,
    host,
    rootDir: absRoot,
    hasLicense: true,
    pluginJson: { name, repository: "local" },
    coverageNotes: [...coverageNotes].sort(),
    hooksJsonFiles,
    mcpConfigFiles,
    ruleFiles,
    skillFiles,
    hookScripts: [...hookScriptsMap.values()],
    mcpScripts: [...mcpScriptsMap.values()],
    binaryFiles: [],
    oversizedFiles,
    capabilities: finalizeCapabilities(
      hookEventsSet,
      hookScriptsMap,
      mcpLocalServersSet,
      mcpRemoteEndpointsSet,
      skillFiles,
      ruleFiles,
    ),
  };
}

function collectSkillMarkdowns(skillsDir: string): string[] {
  if (!fs.existsSync(skillsDir)) return [];
  const out: string[] = [];
  try {
    for (const entry of fs.readdirSync(skillsDir, { withFileTypes: true })) {
      if (entry.isSymbolicLink() || !entry.isDirectory()) continue;
      const skillMd = path.join(skillsDir, entry.name, "SKILL.md");
      if (fs.existsSync(skillMd)) out.push(skillMd);
    }
  } catch {
    return [];
  }
  return out;
}

export function discoverAuditTargets(opts: {
  path?: string;
  workspacePath?: string;
  homeDir: string;
  env?: NodeJS.ProcessEnv;
}): AuditTarget[] {
  if (opts.path !== undefined) {
    if (!opts.path.trim()) throw new Error("Audit path must be a nonempty file or directory.");
    const targetPath = path.resolve(opts.workspacePath ?? process.cwd(), opts.path);
    const stat = fs.statSync(targetPath, { throwIfNoEntry: false });
    if (!stat) throw new Error(`Audit path does not exist: ${targetPath}`);
    if (stat.isDirectory()) {
      const target = scanSingleRoot(targetPath, path.basename(targetPath), "plugin");
      if (!target.manifestFiles?.length && !target.hooksJsonFiles.length &&
          !target.mcpConfigFiles.length && !target.ruleFiles.length && !target.skillFiles.length) {
        throw new Error(`No supported audit files found in directory: ${targetPath}`);
      }
      return [target];
    }

    const file = path.basename(targetPath);
    const basename = file.toLowerCase();
    const isSettings = ["settings.json", "settings.local.json"].includes(basename);
    const isMcp = ["mcp_config.json", "mcp.json", ".mcp.json"].includes(basename);
    const isHook = basename === "hooks.json";
    const isRule = basename === ".cursorrules" || /\.mdc?$/.test(basename);
    if (!stat.isFile() || !(isSettings || isMcp || isHook || isRule)) {
      throw new Error(`Unsupported audit file: ${targetPath}`);
    }
    const target = scanClientConfigTargeted(path.dirname(targetPath), file, "client-config", "generic", {
      hookFiles: isHook || isSettings ? [file] : [],
      mcpFiles: isMcp || isSettings ? [file] : [],
      ruleFiles: isRule && basename !== "skill.md" ? [targetPath] : [],
      skillFiles: basename === "skill.md" ? [targetPath] : [],
      explicitFile: true,
    });
    if (!target) throw new Error(`Audit file could not be read: ${targetPath}`);
    return [target];
  }

  const targets: AuditTarget[] = [];
  const seenRoots = new Set<string>();
  const pushUnique = (t: AuditTarget | null) => {
    if (!t) return;
    const root = path.resolve(t.rootDir);
    const key = `${t.host ?? "generic"}:${t.name}:${process.platform === "win32" ? root.toLowerCase() : root}`;
    if (seenRoots.has(key)) return;
    seenRoots.add(key);
    targets.push(t);
  };

  const geminiHome = opts.env?.GEMINI_HOME?.trim()
    ? path.resolve(opts.env.GEMINI_HOME)
    : path.join(opts.homeDir, ".gemini");
  const geminiCfg = path.join(geminiHome, "config");
  const globalPluginsDir = path.join(geminiCfg, "plugins");

  if (fs.existsSync(globalPluginsDir)) {
    for (const entry of fs.readdirSync(globalPluginsDir, { withFileTypes: true })) {
      if (entry.isDirectory()) {
        pushUnique(scanSingleRoot(path.join(globalPluginsDir, entry.name), entry.name, "plugin", "antigravity"));
      }
    }
  }

  const agyGlobal = scanClientConfigTargeted(
    geminiCfg,
    "global (~/.gemini/config)",
    "global-config",
    "antigravity",
    {
      hookFiles: ["hooks.json"],
      mcpFiles: ["mcp_config.json"],
      ruleFiles: listImmediateMatchingFiles(path.join(geminiCfg, "rules"), (n) => /\.mdc?$/i.test(n)),
      skillFiles: collectSkillMarkdowns(path.join(geminiHome, "antigravity", "skills")),
    },
  );
  pushUnique(agyGlobal);

  // Global Claude Code (~/.claude) — targeted config files ONLY (never walk projects/statsig)
  const claudeHome = opts.env?.CLAUDE_CONFIG_DIR?.trim()
    ? path.resolve(opts.env.CLAUDE_CONFIG_DIR)
    : path.join(opts.homeDir, ".claude");
  const claudePluginsDir = path.join(claudeHome, "plugins");
  if (fs.existsSync(claudePluginsDir)) {
    for (const entry of fs.readdirSync(claudePluginsDir, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue;
      const pDir = path.join(claudePluginsDir, entry.name);
      if (
        fs.existsSync(path.join(pDir, "plugin.json")) ||
        fs.existsSync(path.join(pDir, ".claude-plugin", "plugin.json"))
      ) {
        pushUnique(scanSingleRoot(pDir, entry.name, "plugin", "claude-code"));
      }
    }
  }
  pushUnique(
    scanClientConfigTargeted(claudeHome, "Claude Code configuration", "client-config", "claude-code", {
      hookFiles: ["settings.json", "settings.local.json", "hooks.json"],
      mcpFiles: [".mcp.json", "mcp.json", "settings.json", "settings.local.json"],
      ruleFiles: [
        ...(fs.existsSync(path.join(claudeHome, "CLAUDE.md")) ? [path.join(claudeHome, "CLAUDE.md")] : []),
        ...listImmediateMatchingFiles(path.join(claudeHome, "commands"), (n) => /\.md$/i.test(n)),
        ...listImmediateMatchingFiles(path.join(claudeHome, "agents"), (n) => /\.md$/i.test(n)),
      ],
      skillFiles: collectSkillMarkdowns(path.join(claudeHome, "skills")),
    }),
  );

  for (const configFile of new Set([path.join(opts.homeDir, ".claude.json"), `${claudeHome}.json`])) {
    const file = path.basename(configFile);
    pushUnique(scanClientConfigTargeted(path.dirname(configFile), `Claude Code user settings (${configFile})`, "client-config", "claude-code", {
      hookFiles: [file],
      mcpFiles: [file],
      ruleFiles: [],
      skillFiles: [],
      projectSettings: true,
    }));
  }

  // Global Cursor (~/.cursor) — targeted config files ONLY (never walk extensions/User)
  const cursorHome = path.join(opts.homeDir, ".cursor");
  pushUnique(
    scanClientConfigTargeted(cursorHome, "cursor (~/.cursor)", "client-config", "cursor", {
      hookFiles: ["hooks.json"],
      mcpFiles: ["mcp.json"],
      ruleFiles: listImmediateMatchingFiles(path.join(cursorHome, "rules"), (n) => /\.mdc?$/i.test(n)),
      skillFiles: collectSkillMarkdowns(path.join(cursorHome, "skills")),
    }),
  );

  // Workspace targets
  if (opts.workspacePath) {
    const wsRoot = path.resolve(opts.workspacePath);
    const wsAgents = path.join(wsRoot, ".agents");
    if (fs.existsSync(wsAgents)) {
      const wsPlugins = path.join(wsAgents, "plugins");
      if (fs.existsSync(wsPlugins)) {
        for (const entry of fs.readdirSync(wsPlugins, { withFileTypes: true })) {
          if (entry.isDirectory()) {
            pushUnique(scanSingleRoot(path.join(wsPlugins, entry.name), entry.name, "plugin", "antigravity"));
          }
        }
      }
      pushUnique(
        scanClientConfigTargeted(wsAgents, "workspace (.agents)", "workspace-config", "antigravity", {
          hookFiles: ["hooks.json"],
          mcpFiles: ["mcp_config.json", "mcp.json"],
          ruleFiles: walkFiles(wsAgents, path.join(wsAgents, "rules")).filter((f) => /\.mdc?$/i.test(f)),
          skillFiles: walkFiles(wsAgents, path.join(wsAgents, "skills")).filter((f) => /\.md$/i.test(f)),
        }),
      );
    }

    // Workspace Claude Code (.mcp.json, CLAUDE.md, .claude/*)
    const wsClaudeDir = path.join(wsRoot, ".claude");
    const wsClaudeHooks: string[] = [];
    const wsClaudeMcps: string[] = [];
    const wsClaudeRules: string[] = [];
    if (fs.existsSync(path.join(wsRoot, ".mcp.json"))) wsClaudeMcps.push(".mcp.json");
    if (fs.existsSync(path.join(wsRoot, "CLAUDE.md"))) wsClaudeRules.push(path.join(wsRoot, "CLAUDE.md"));
    if (fs.existsSync(wsClaudeDir)) {
      wsClaudeHooks.push(".claude/settings.json", ".claude/settings.local.json", ".claude/hooks.json");
      wsClaudeMcps.push(".claude/settings.json", ".claude/settings.local.json", ".claude/.mcp.json");
      wsClaudeRules.push(
        ...listImmediateMatchingFiles(path.join(wsClaudeDir, "commands"), (n) => /\.md$/i.test(n)),
        ...listImmediateMatchingFiles(path.join(wsClaudeDir, "agents"), (n) => /\.md$/i.test(n)),
      );
    }
    pushUnique(
      scanClientConfigTargeted(wsRoot, "workspace (claude-code)", "client-config", "claude-code", {
        hookFiles: wsClaudeHooks,
        mcpFiles: wsClaudeMcps,
        ruleFiles: wsClaudeRules,
        skillFiles: collectSkillMarkdowns(path.join(wsClaudeDir, "skills")),
      }),
    );

    // Workspace Cursor (.cursor/*, .cursorrules)
    const wsCursorDir = path.join(wsRoot, ".cursor");
    const wsCursorRules = [
      ...(fs.existsSync(path.join(wsRoot, ".cursorrules")) ? [path.join(wsRoot, ".cursorrules")] : []),
      ...listImmediateMatchingFiles(path.join(wsCursorDir, "rules"), (n) => /\.mdc?$/i.test(n)),
    ];
    pushUnique(
      scanClientConfigTargeted(wsRoot, "workspace (cursor)", "client-config", "cursor", {
        hookFiles: [".cursor/hooks.json"],
        mcpFiles: [".cursor/mcp.json"],
        ruleFiles: wsCursorRules,
        skillFiles: collectSkillMarkdowns(path.join(wsCursorDir, "skills")),
      }),
    );
  }

  return targets;
}
