import fs from "node:fs";
import path from "node:path";

const MAX_READ_BYTES = 1024 * 1024;
const SKIP_DIRS = new Set([".git", "node_modules", ".test-dist", "coverage"]);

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
  kind: "plugin" | "global-config" | "workspace-config";
  rootDir: string;
  pluginJson?: Record<string, unknown>;
  packageJson?: Record<string, unknown>;
  hasLicense: boolean;
  hooksJsonFiles: AuditFile[];
  mcpConfigFiles: AuditFile[];
  ruleFiles: AuditFile[];
  skillFiles: AuditFile[];
  hookScripts: AuditFile[];
  mcpScripts: AuditFile[];
  binaryFiles: AuditFile[];
  oversizedFiles: AuditFile[];
}

const BINARY_EXTENSIONS = new Set([".exe", ".dll", ".so", ".dylib", ".node", ".bin"]);

function isWithinRoot(rootDir: string, candidate: string): boolean {
  const realRoot = fs.existsSync(rootDir) ? fs.realpathSync(rootDir) : rootDir;
  const realCandidate = fs.existsSync(candidate) ? fs.realpathSync(candidate) : candidate;
  const rel = path.relative(realRoot, realCandidate);
  return rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
}

function readJsonSafe(filePath: string): Record<string, unknown> | undefined {
  try {
    if (!fs.existsSync(filePath)) return undefined;
    const st = fs.lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile() || st.size > MAX_READ_BYTES) return undefined;
    const raw = fs.readFileSync(filePath, "utf8").replace(/^\uFEFF/, "");
    const parsed = JSON.parse(raw) as unknown;
    return parsed && typeof parsed === "object" && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : undefined;
  } catch {
    return undefined;
  }
}

function readTextFileSafe(rootDir: string, absPath: string): AuditFile | null {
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

function expandPluginRootVars(s: string, rootDir: string): string {
  return s
    .replace(/\$\{PLUGIN_ROOT\}|\$PLUGIN_ROOT\b/g, rootDir)
    .replace(/\$\{AGY_PLUGIN_ROOT\}|\$AGY_PLUGIN_ROOT\b/g, rootDir);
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

  // Also detect p.resolve(d,'dist','hook.mjs') or path literals inside `node -e "..."` bootstrappers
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

function extractReferencedScripts(
  hooksObj: Record<string, unknown>,
  baseDir: string,
  rootDir: string,
): AuditFile[] {
  const found = new Map<string, AuditFile>();
  const commandEntries: Array<{ event: string; command: string }> = [];

  for (const hookConfig of Object.values(hooksObj)) {
    if (!hookConfig || typeof hookConfig !== "object") continue;
    const hc = hookConfig as Record<string, unknown>;
    for (const evKey of ["SessionStart", "PreInvocation", "PostInvocation", "Stop"]) {
      const list = Array.isArray(hc[evKey]) ? hc[evKey] : [];
      for (const h of list) {
        if (h && typeof h === "object" && typeof (h as Record<string, unknown>).command === "string") {
          commandEntries.push({ event: evKey, command: (h as Record<string, unknown>).command as string });
        }
      }
    }
    for (const evKey of ["PreToolUse", "PostToolUse"]) {
      const groups = Array.isArray(hc[evKey]) ? hc[evKey] : [];
      for (const g of groups) {
        if (!g || typeof g !== "object") continue;
        const hooks = Array.isArray((g as Record<string, unknown>).hooks)
          ? ((g as Record<string, unknown>).hooks as unknown[])
          : [];
        for (const h of hooks) {
          if (h && typeof h === "object" && typeof (h as Record<string, unknown>).command === "string") {
            commandEntries.push({ event: evKey, command: (h as Record<string, unknown>).command as string });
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
          loaded.hookEvents = new Set<string>();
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

function extractMcpScripts(mcpObj: Record<string, unknown>, rootDir: string): AuditFile[] {
  const found = new Map<string, AuditFile>();
  const servers = mcpObj.mcpServers;
  if (!servers || typeof servers !== "object" || Array.isArray(servers)) return [];

  for (const srvVal of Object.values(servers as Record<string, unknown>)) {
    if (!srvVal || typeof srvVal !== "object") continue;
    const srv = srvVal as Record<string, unknown>;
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

function hasBinaryMagic(head: Buffer | undefined, isBinExt: boolean): boolean {
  if (!head || head.length < 4) return false;
  // ELF
  if (head[0] === 0x7f && head[1] === 0x45 && head[2] === 0x4c && head[3] === 0x46) return true;
  // Mach-O 32/64/universal
  const u32be = head.readUInt32BE(0);
  if (u32be === 0xfeedface || u32be === 0xfeedfacf || u32be === 0xcffaedfe || u32be === 0xcefaedfe || u32be === 0xcafebabe) {
    return true;
  }
  // Windows PE ("MZ" + valid e_lfanew pointing to "PE\0\0" or binary extension)
  if (head[0] === 0x4d && head[1] === 0x5a) {
    if (isBinExt) return true;
    if (head.length >= 64) {
      const peOffset = head.readUInt32LE(60);
      if (peOffset > 0 && peOffset <= 4096) return true;
    }
  }
  return false;
}

export function scanSingleRoot(
  rootDir: string,
  name: string,
  kind: AuditTarget["kind"],
): AuditTarget {
  const absRoot = path.resolve(rootDir);
  const pluginJson =
    readJsonSafe(path.join(absRoot, "plugin.json")) ??
    readJsonSafe(path.join(absRoot, ".antigravity-plugin", "plugin.json")) ??
    readJsonSafe(path.join(absRoot, ".claude-plugin", "plugin.json"));
  const packageJson = readJsonSafe(path.join(absRoot, "package.json"));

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
    oversizedFiles,
  };
}

export function discoverAuditTargets(opts: {
  path?: string;
  workspacePath?: string;
  homeDir: string;
}): AuditTarget[] {
  if (opts.path) {
    const p = path.resolve(opts.path);
    return [scanSingleRoot(p, path.basename(p), "plugin")];
  }

  const targets: AuditTarget[] = [];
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
      if (
        wsTarget.hooksJsonFiles.length > 0 ||
        wsTarget.mcpConfigFiles.length > 0 ||
        wsTarget.ruleFiles.length > 0 ||
        wsTarget.skillFiles.length > 0
      ) {
        targets.push(wsTarget);
      }
    }
  }

  return targets;
}
