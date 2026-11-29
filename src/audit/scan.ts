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
  binaryFiles: AuditFile[];
}

const BINARY_EXTENSIONS = new Set([".exe", ".dll", ".so", ".dylib", ".node", ".bin"]);

function isWithinRoot(rootDir: string, candidate: string): boolean {
  const rel = path.relative(rootDir, candidate);
  return rel !== ".." && !rel.startsWith(`..${path.sep}`) && !path.isAbsolute(rel);
}

function readJsonSafe(filePath: string): Record<string, unknown> | undefined {
  try {
    if (!fs.existsSync(filePath)) return undefined;
    const st = fs.lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile() || st.size > MAX_READ_BYTES) return undefined;
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8")) as unknown;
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
        const head = Buffer.alloc(Math.min(16, st.size));
        fs.readSync(fd, head, 0, head.length, 0);
        return {
          relPath: path.relative(rootDir, absPath).replace(/\\/g, "/"),
          absPath,
          headBytes: head,
          isBinaryExtension,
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
      isBinaryExtension: false,
    };
  } catch {
    return null;
  }
}

function walkFiles(rootDir: string, startDir: string): string[] {
  if (!fs.existsSync(startDir)) return [];
  const out: string[] = [];
  const stack = [startDir];
  while (stack.length > 0) {
    const current = stack.pop()!;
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

function extractReferencedScripts(hooksObj: Record<string, unknown>, baseDir: string, rootDir: string): AuditFile[] {
  const found = new Map<string, AuditFile>();
  const commands: string[] = [];

  for (const hookConfig of Object.values(hooksObj)) {
    if (!hookConfig || typeof hookConfig !== "object") continue;
    const hc = hookConfig as Record<string, unknown>;
    for (const evKey of ["SessionStart", "PreInvocation", "PostInvocation", "Stop"]) {
      const list = Array.isArray(hc[evKey]) ? hc[evKey] : [];
      for (const h of list) {
        if (h && typeof h === "object" && typeof (h as Record<string, unknown>).command === "string") {
          commands.push((h as Record<string, unknown>).command as string);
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
            commands.push((h as Record<string, unknown>).command as string);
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
  const binaryFiles: AuditFile[] = [];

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

  // Scan whole root for executable binaries
  for (const file of walkFiles(absRoot, absRoot)) {
    const af = readTextFileSafe(absRoot, file);
    if (!af) continue;
    const head = af.headBytes;
    const isMagicBinary =
      Boolean(head && head.length >= 4) &&
      ((head![0] === 0x7f && head![1] === 0x45 && head![2] === 0x4c && head![3] === 0x46) ||
        (head![0] === 0x4d && head![1] === 0x5a && af.isBinaryExtension));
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
    binaryFiles,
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

  // Global config hooks / mcp_config
  const hasGlobalHooks = fs.existsSync(path.join(geminiCfg, "hooks.json"));
  const hasGlobalMcp = fs.existsSync(path.join(geminiCfg, "mcp_config.json"));
  if (hasGlobalHooks || hasGlobalMcp) {
    const t = scanSingleRoot(geminiCfg, "global (~/.gemini/config)", "global-config");
    t.hasLicense = true;
    t.pluginJson = { name: "global (~/.gemini/config)", repository: "local" };
    targets.push(t);
  }

  // Workspace .agents/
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
