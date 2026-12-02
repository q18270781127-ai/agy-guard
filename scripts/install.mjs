#!/usr/bin/env node
import { promises as fs } from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");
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

function getHomeDir() {
  if (process.platform === "win32") {
    const driveHome =
      process.env.HOMEDRIVE && process.env.HOMEPATH
        ? `${process.env.HOMEDRIVE}${process.env.HOMEPATH}`
        : "";
    return process.env.USERPROFILE || driveHome || process.env.HOME || os.homedir();
  }
  return process.env.HOME || process.env.USERPROFILE || os.homedir();
}

function getGeminiConfigDir() {
  const explicitGemini = process.env.GEMINI_HOME?.trim();
  const base = explicitGemini ? path.resolve(explicitGemini) : path.join(getHomeDir(), ".gemini");
  return path.join(base, "config");
}

function parseCliArgs(argv) {
  const args = argv.slice(2);
  let command = "install";
  if (args[0] && !args[0].startsWith("-")) {
    command = args.shift();
  }

  const defaultConfigDir = getGeminiConfigDir();
  let targetDir = path.join(defaultConfigDir, "plugins", PLUGIN_NAME);
  let configPath = path.join(defaultConfigDir, "config.json");
  let targetExplicit = false;
  let skipEnable = false;

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--target" && i + 1 < args.length) {
      targetDir = path.resolve(args[++i]);
      targetExplicit = true;
    } else if (a === "--config" && i + 1 < args.length) {
      const cfgArg = path.resolve(args[++i]);
      if (!cfgArg.toLowerCase().endsWith(".json")) {
        configPath = path.join(cfgArg, "config.json");
        if (!targetExplicit) {
          targetDir = path.join(cfgArg, "plugins", PLUGIN_NAME);
        }
      } else {
        configPath = cfgArg;
      }
    } else if (a === "--skip-enable") {
      skipEnable = true;
    } else if (a === "-h" || a === "--help") {
      command = "help";
    }
  }

  return { command, targetDir, configPath, skipEnable };
}

async function exists(p) {
  try {
    await fs.access(p);
    return true;
  } catch {
    return false;
  }
}

async function readConfigStrict(filePath) {
  if (!(await exists(filePath))) return {};
  const raw = (await fs.readFile(filePath, "utf8")).replace(/^\uFEFF/, "").trim();
  if (!raw) return {};
  const parsed = JSON.parse(raw);
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error(`Refusing to overwrite non-object config file: ${filePath}`);
  }
  return parsed;
}

async function writeJsonAtomic(filePath, obj) {
  await fs.mkdir(path.dirname(filePath), { recursive: true });
  const tmpPath = `${filePath}.tmp.${process.pid}.${Date.now()}`;
  await fs.writeFile(tmpPath, `${JSON.stringify(obj, null, 2)}\n`, "utf8");
  try {
    await fs.rename(tmpPath, filePath);
  } catch {
    await fs.copyFile(tmpPath, filePath);
    await fs.rm(tmpPath, { force: true }).catch(() => {});
  }
}

async function installPlugin(targetDir, configPath, skipEnable) {
  for (const rel of RUNTIME_FILES) {
    const src = path.join(REPO_ROOT, rel);
    if (!(await exists(src))) {
      throw new Error(`Missing required file ${rel}. Run "npm run build" first.`);
    }
  }

  let existingCfg = null;
  if (!skipEnable) {
    existingCfg = await readConfigStrict(configPath);
  }

  await fs.mkdir(targetDir, { recursive: true });
  for (const rel of RUNTIME_FILES) {
    const src = path.join(REPO_ROOT, rel);
    const dst = path.join(targetDir, rel);
    await fs.mkdir(path.dirname(dst), { recursive: true });
    await fs.copyFile(src, dst);
    if (process.platform !== "win32" && (rel.endsWith(".mjs") || rel.endsWith(".sh"))) {
      await fs.chmod(dst, 0o755).catch(() => {});
    }
  }
  for (const rel of OPTIONAL_FILES) {
    const src = path.join(REPO_ROOT, rel);
    if (await exists(src)) {
      const dst = path.join(targetDir, rel);
      await fs.mkdir(path.dirname(dst), { recursive: true });
      await fs.copyFile(src, dst);
    }
  }

  // Auto-clean legacy agy-guard plugin registration so hooks never double-fire
  const pluginsParent = path.dirname(targetDir);
  const legacyDir = path.join(pluginsParent, LEGACY_PLUGIN_NAME);
  if (path.basename(targetDir) === PLUGIN_NAME && legacyDir !== targetDir && (await exists(legacyDir))) {
    await fs.rm(legacyDir, { recursive: true, force: true });
    console.log(`Migrated legacy plugin directory ${legacyDir} -> ${targetDir}`);
  }

  if (!skipEnable && existingCfg) {
    const plugins =
      existingCfg.plugins && typeof existingCfg.plugins === "object" && !Array.isArray(existingCfg.plugins)
        ? { ...existingCfg.plugins }
        : {};
    if (LEGACY_PLUGIN_NAME in plugins) {
      delete plugins[LEGACY_PLUGIN_NAME];
    }
    plugins[PLUGIN_NAME] = { enabled: true };
    existingCfg.plugins = plugins;
    await writeJsonAtomic(configPath, existingCfg);
  }

  console.log(`Installed ${PLUGIN_NAME} to ${targetDir}`);
  if (!skipEnable) {
    console.log(`Enabled ${PLUGIN_NAME} in ${configPath}`);
  }
}

async function uninstallPlugin(targetDir, configPath) {
  if (await exists(targetDir)) {
    await fs.rm(targetDir, { recursive: true, force: true });
    console.log(`Removed ${targetDir}`);
  } else {
    console.log(`${targetDir} not present (nothing to remove)`);
  }

  if (await exists(configPath)) {
    const cfg = await readConfigStrict(configPath);
    if (cfg.plugins && typeof cfg.plugins === "object" && !Array.isArray(cfg.plugins)) {
      const plugins = { ...cfg.plugins };
      if (PLUGIN_NAME in plugins) {
        delete plugins[PLUGIN_NAME];
        cfg.plugins = plugins;
        await writeJsonAtomic(configPath, cfg);
        console.log(`Removed ${PLUGIN_NAME} entry from ${configPath}`);
      }
    }
  }
}

async function statusPlugin(targetDir, configPath) {
  const installed = await exists(path.join(targetDir, "plugin.json"));
  let enabled = null;
  try {
    const cfg = await readConfigStrict(configPath);
    enabled = cfg.plugins?.[PLUGIN_NAME]?.enabled ?? null;
  } catch {
    enabled = "invalid_config";
  }
  console.log(JSON.stringify({ plugin: PLUGIN_NAME, targetDir, installed, configPath, enabled }, null, 2));
}

async function main() {
  const args = process.argv.slice(2);
  if (args.includes("--host") && !args.includes("--help") && !args.includes("-h")) {
    const cli = path.join(REPO_ROOT, "dist", "cli.mjs");
    const command = args[0]?.startsWith("-") ? ["install", ...args] : args;
    process.argv = [process.execPath, cli, ...command];
    await import(pathToFileURL(cli).href);
    return;
  }
  const { command, targetDir, configPath, skipEnable } = parseCliArgs(process.argv);
  if (command === "help") {
    console.log("Usage: node scripts/install.mjs [install|uninstall|status] [--host antigravity|claude-code|cursor|all] [--target <dir>] [--config <path|dir>] [--skip-enable]");
    return;
  }
  if (command === "install") {
    await installPlugin(targetDir, configPath, skipEnable);
  } else if (command === "uninstall") {
    await uninstallPlugin(targetDir, configPath);
  } else if (command === "status") {
    await statusPlugin(targetDir, configPath);
  } else {
    console.error(`Unknown subcommand "${command}". Expected install, uninstall, or status.`);
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(String(err));
  process.exit(1);
});
