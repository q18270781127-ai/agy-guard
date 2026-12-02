import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { resolveHomeDir } from "../config.js";

const PLUGIN_NAME = "safelatch";
const LEGACY_PLUGIN_NAME = "agy-guard";

const RUNTIME_FILES = [
  "plugin.json",
  "hooks.json",
  "mcp_config.json",
  "rules/AGENTS.md",
  "dist/hook.mjs",
  "dist/mcp-server.mjs",
  "dist/cli.mjs",
  "scripts/hook.mjs",
  "scripts/install.mjs",
];

const OPTIONAL_FILES = [
  "LICENSE",
  "assets/logo.svg",
  "README.md",
  "README.zh-CN.md",
  "COMPARISONS.md",
  "SECURITY.md",
  "CHANGELOG.md",
  "docs/hook-protocol-notes.md",
];

function resolvePackageRoot(): string {
  const here = path.dirname(fileURLToPath(import.meta.url));
  const candidates = [here, path.resolve(here, ".."), path.resolve(here, "..", "..")];
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, "plugin.json")) && fs.existsSync(path.join(dir, "dist", "hook.mjs"))) {
      return dir;
    }
  }
  return path.resolve(here, "..");
}

function getDefaultGeminiConfigDir(env: NodeJS.ProcessEnv = process.env): string {
  const explicitGemini = env.GEMINI_HOME?.trim();
  const base = explicitGemini ? path.resolve(explicitGemini) : path.join(resolveHomeDir(env), ".gemini");
  return path.join(base, "config");
}

function readConfigStrict(filePath: string): Record<string, unknown> {
  if (!fs.existsSync(filePath)) return {};
  const raw = fs.readFileSync(filePath, "utf8").replace(/^\uFEFF/, "").trim();
  if (!raw) return {};
  const parsed = JSON.parse(raw) as unknown;
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Refusing to overwrite non-object config file: ${filePath}`);
  }
  return parsed as Record<string, unknown>;
}

function writeJsonAtomic(filePath: string, obj: Record<string, unknown>): void {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.tmp.${process.pid}.${Date.now()}`;
  fs.writeFileSync(tmpPath, `${JSON.stringify(obj, null, 2)}\n`, "utf8");
  try {
    fs.renameSync(tmpPath, filePath);
  } catch {
    fs.copyFileSync(tmpPath, filePath);
    try {
      fs.rmSync(tmpPath, { force: true });
    } catch {
      // ignore cleanup failure
    }
  }
}

export interface PluginInstallOptions {
  targetDir?: string;
  configArg?: string;
  skipEnable?: boolean;
  env?: NodeJS.ProcessEnv;
  homeDir?: string;
  host?: InstallHost;
}

type InstallHost = "antigravity" | "claude-code" | "cursor" | "all";
type ExternalHost = "claude-code" | "cursor";

export function parseInstallHost(host?: string): InstallHost {
  if (host === undefined || host === "antigravity") return "antigravity";
  if (host === "claude-code" || host === "cursor" || host === "all") return host;
  throw new Error("Expected --host antigravity, claude-code, cursor, or all.");
}

export interface ResolvedInstallTargets {
  targetDir: string;
  configPath: string;
}

export function resolveInstallTargets(opts: PluginInstallOptions = {}): ResolvedInstallTargets {
  const env = opts.env ?? process.env;
  const defaultConfigDir = opts.homeDir && !env.GEMINI_HOME?.trim()
    ? path.join(opts.homeDir, ".gemini", "config") : getDefaultGeminiConfigDir(env);
  let targetDir = opts.targetDir ? path.resolve(opts.targetDir) : path.join(defaultConfigDir, "plugins", PLUGIN_NAME);
  let configPath = path.join(defaultConfigDir, "config.json");

  if (opts.configArg) {
    const resolvedCfg = path.resolve(opts.configArg);
    const looksLikeFile =
      resolvedCfg.toLowerCase().endsWith(".json") ||
      (fs.existsSync(resolvedCfg) && fs.statSync(resolvedCfg).isFile());
    if (looksLikeFile) {
      configPath = resolvedCfg;
    } else {
      configPath = path.join(resolvedCfg, "config.json");
      if (!opts.targetDir) {
        targetDir = path.join(resolvedCfg, "plugins", PLUGIN_NAME);
      }
    }
  }

  return { targetDir, configPath };
}

function copyRuntimeFiles(targetDir: string): void {
  const pkgRoot = resolvePackageRoot();
  for (const rel of RUNTIME_FILES) {
    const src = path.join(pkgRoot, rel);
    if (!fs.existsSync(src)) {
      throw new Error(`Missing required file ${rel}. Run "npm run build" first.`);
    }
  }

  if (path.resolve(targetDir) === pkgRoot) throw new Error("Installation target must be outside the package root.");
  fs.mkdirSync(targetDir, { recursive: true });
  for (const rel of RUNTIME_FILES) {
    const src = path.join(pkgRoot, rel);
    const dst = path.join(targetDir, rel);
    fs.mkdirSync(path.dirname(dst), { recursive: true });
    fs.copyFileSync(src, dst);
    if (process.platform !== "win32" && (rel.endsWith(".mjs") || rel.endsWith(".sh"))) {
      try {
        fs.chmodSync(dst, 0o755);
      } catch {
        // ignore chmod errors
      }
    }
  }

  for (const rel of OPTIONAL_FILES) {
    const src = path.join(pkgRoot, rel);
    if (fs.existsSync(src)) {
      const dst = path.join(targetDir, rel);
      fs.mkdirSync(path.dirname(dst), { recursive: true });
      fs.copyFileSync(src, dst);
    }
  }

}

function runAntigravityInstall(opts: PluginInstallOptions): string {
  const { targetDir, configPath } = resolveInstallTargets(opts);
  const lines: string[] = [];
  const existingCfg = opts.skipEnable ? null : readConfigStrict(configPath);
  copyRuntimeFiles(targetDir);
  const pluginsParent = path.dirname(targetDir);
  const legacyDir = path.join(pluginsParent, LEGACY_PLUGIN_NAME);
  if (path.basename(targetDir) === PLUGIN_NAME && legacyDir !== targetDir && fs.existsSync(legacyDir)) {
    fs.rmSync(legacyDir, { recursive: true, force: true });
    lines.push(`Migrated legacy plugin directory ${legacyDir} -> ${targetDir}`);
  }

  if (!opts.skipEnable && existingCfg) {
    const plugins =
      existingCfg.plugins && typeof existingCfg.plugins === "object" && !Array.isArray(existingCfg.plugins)
        ? { ...(existingCfg.plugins as Record<string, unknown>) }
        : {};
    if (LEGACY_PLUGIN_NAME in plugins) {
      delete plugins[LEGACY_PLUGIN_NAME];
    }
    plugins[PLUGIN_NAME] = { enabled: true };
    existingCfg.plugins = plugins;
    writeJsonAtomic(configPath, existingCfg);
  }

  lines.push(`Installed ${PLUGIN_NAME} to ${targetDir}`);
  if (!opts.skipEnable) {
    lines.push(`Enabled ${PLUGIN_NAME} in ${configPath}`);
  }
  return lines.join("\n");
}

function runAntigravityUninstall(opts: PluginInstallOptions): string {
  const { targetDir, configPath } = resolveInstallTargets(opts);
  const lines: string[] = [];

  if (fs.existsSync(targetDir)) {
    fs.rmSync(targetDir, { recursive: true, force: true });
    lines.push(`Removed ${targetDir}`);
  } else {
    lines.push(`${targetDir} not present (nothing to remove)`);
  }

  if (fs.existsSync(configPath)) {
    const cfg = readConfigStrict(configPath);
    if (cfg.plugins && typeof cfg.plugins === "object" && !Array.isArray(cfg.plugins)) {
      const plugins = { ...(cfg.plugins as Record<string, unknown>) };
      if (PLUGIN_NAME in plugins) {
        delete plugins[PLUGIN_NAME];
        cfg.plugins = plugins;
        writeJsonAtomic(configPath, cfg);
        lines.push(`Removed ${PLUGIN_NAME} entry from ${configPath}`);
      }
    }
  }
  return lines.join("\n");
}

function hookOptions(value: unknown, field: string): Record<string, unknown> {
  if (value === undefined) return {};
  if (value && typeof value === "object" && !Array.isArray(value)) return value as Record<string, unknown>;
  throw new Error(`Refusing to replace invalid ${field}`);
}

function hookList(value: unknown, field: string): unknown[] {
  if (value === undefined) return [];
  if (Array.isArray(value)) return value;
  throw new Error(`Refusing to replace invalid ${field}`);
}

function matchesCommand(value: unknown, command: string): boolean {
  return Boolean(value && typeof value === "object" && (value as { command?: string }).command === command);
}

function prepareExternalHost(host: ExternalHost, opts: PluginInstallOptions, install: boolean) {
  const env = opts.env ?? process.env;
  const home = opts.homeDir ?? resolveHomeDir(env);
  const defaultDir = host === "claude-code" && env.CLAUDE_CONFIG_DIR?.trim()
    ? path.resolve(env.CLAUDE_CONFIG_DIR) : path.join(home, host === "claude-code" ? ".claude" : ".cursor");
  const fileName = host === "claude-code" ? "settings.json" : "hooks.json";
  const config = opts.configArg ? path.resolve(opts.configArg) : defaultDir;
  const configPath = config.toLowerCase().endsWith(".json") ? config : path.join(config, fileName);
  const target = opts.targetDir ? path.resolve(opts.targetDir) : path.join(path.dirname(configPath), PLUGIN_NAME);
  const commandPath = path.join(target, "scripts", "hook.mjs").replaceAll(path.sep, "/");
  const hookConfig = path.resolve(configPath).replaceAll(path.sep, "/");
  if (/["$`\r\n]/.test(commandPath + hookConfig)) throw new Error("Hook paths contain unsupported shell characters.");
  const commandFor = (mode: string) => `node "${commandPath}" ${mode} "${hookConfig}"`;
  const editConfig = !opts.skipEnable || !install;
  const cfg = editConfig ? readConfigStrict(configPath) : {};
  const before = JSON.stringify(cfg);
  const hooks = hookOptions(cfg.hooks, "hooks");

  if (host === "claude-code" && editConfig) {
    const command = commandFor("claude-pre-tool-use");
    const original = hookList(hooks.PreToolUse, "hooks.PreToolUse");
    let found = false;
    const entries = original.flatMap((entry) => {
      if (!entry || typeof entry !== "object" || Array.isArray(entry)) return [entry];
      const group = entry as Record<string, unknown>;
      const nested = Array.isArray(group.hooks) ? group.hooks : [];
      const remaining = nested.filter((hook) => !matchesCommand(hook, command));
      if (remaining.length === nested.length) return [entry];
      found = true;
      if (install) return [entry];
      return remaining.length ? [{ ...group, hooks: remaining }] : [];
    });
    if (install && !found) entries.push({
      matcher: "Bash|Write|Edit|MultiEdit|NotebookEdit|mcp__.*",
      hooks: [{ type: "command", command }],
    });
    if (install || found) {
      if (entries.length) hooks.PreToolUse = entries;
      else delete hooks.PreToolUse;
      cfg.hooks = hooks;
    }
  }

  if (host === "cursor" && editConfig) {
    if (cfg.version !== undefined && cfg.version !== 1) throw new Error("Unsupported Cursor hooks config version.");
    for (const [event, mode] of [
      ["beforeShellExecution", "cursor-before-shell"], ["beforeMCPExecution", "cursor-before-mcp"],
    ] as const) {
      const command = commandFor(mode);
      const original = hookList(hooks[event], "hooks." + event);
      if (install) {
        hooks[event] = original.some((hook) => matchesCommand(hook, command)) ? original : [...original, { command }];
        cfg.hooks = hooks;
        cfg.version ??= 1;
      } else {
        const remaining = original.filter((hook) => !matchesCommand(hook, command));
        if (remaining.length === original.length) continue;
        if (remaining.length) hooks[event] = remaining;
        else delete hooks[event];
      }
    }
  }

  return () => {
    if (install) copyRuntimeFiles(target);
    if (JSON.stringify(cfg) !== before) writeJsonAtomic(configPath, cfg);
    return `${host}: ${install ? "installed" : "unregistered"} SafeLatch hooks in ${configPath}`;
  };
}

function runHostInstaller(opts: PluginInstallOptions, install: boolean) {
  const host = opts.host ?? "antigravity";
  if (host === "all" && (opts.configArg || opts.targetDir)) {
    throw new Error("--host all uses the default config and installation path for each host.");
  }
  const external: ExternalHost[] = host === "all" ? ["claude-code", "cursor"] : host === "antigravity" ? [] : [host];
  const planned = external.map((item) => prepareExternalHost(item, opts, install));
  const lines: string[] = [];
  if (host === "all" || host === "antigravity") {
    lines.push(install ? runAntigravityInstall(opts) : runAntigravityUninstall(opts));
  }
  for (const apply of planned) lines.push(apply());
  return { stdout: lines.join("\n") + "\n", exitCode: 0 };
}

export function runPluginInstall(opts: PluginInstallOptions = {}) {
  return runHostInstaller(opts, true);
}

export function runPluginUninstall(opts: PluginInstallOptions = {}) {
  return runHostInstaller(opts, false);
}

export function runPluginStatus(opts: PluginInstallOptions = {}): { stdout: string; exitCode: number } {
  const { targetDir, configPath } = resolveInstallTargets(opts);
  const installed = fs.existsSync(path.join(targetDir, "plugin.json"));
  let enabled: unknown = null;
  try {
    const cfg = readConfigStrict(configPath);
    const plugins = cfg.plugins as Record<string, { enabled?: boolean } | undefined> | undefined;
    enabled = plugins?.[PLUGIN_NAME]?.enabled ?? null;
  } catch {
    enabled = "invalid_config";
  }
  return {
    stdout: `${JSON.stringify({ plugin: PLUGIN_NAME, targetDir, installed, configPath, enabled }, null, 2)}\n`,
    exitCode: 0,
  };
}
