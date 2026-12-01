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
}

export interface ResolvedInstallTargets {
  targetDir: string;
  configPath: string;
}

export function resolveInstallTargets(opts: PluginInstallOptions = {}): ResolvedInstallTargets {
  const env = opts.env ?? process.env;
  const defaultConfigDir = getDefaultGeminiConfigDir(env);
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

export function runPluginInstall(opts: PluginInstallOptions = {}): { stdout: string; exitCode: number } {
  const pkgRoot = resolvePackageRoot();
  const { targetDir, configPath } = resolveInstallTargets(opts);
  const lines: string[] = [];

  for (const rel of RUNTIME_FILES) {
    const src = path.join(pkgRoot, rel);
    if (!fs.existsSync(src)) {
      throw new Error(`Missing required file ${rel}. Run "npm run build" first.`);
    }
  }

  let existingCfg: Record<string, unknown> | null = null;
  if (!opts.skipEnable) {
    existingCfg = readConfigStrict(configPath);
  }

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
  return { stdout: `${lines.join("\n")}\n`, exitCode: 0 };
}

export function runPluginUninstall(opts: PluginInstallOptions = {}): { stdout: string; exitCode: number } {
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
  return { stdout: `${lines.join("\n")}\n`, exitCode: 0 };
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
