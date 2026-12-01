import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export type GuardMode = "enforce" | "ask-only" | "monitor" | "off";
export type PassDecision = "ask" | "allow";
export type LangSetting = "auto" | "en" | "zh";

export interface SnapshotConfig {
  enabled: boolean;
  maxFileBytes: number;
  maxSnapshotBytes: number;
  maxTotalBytes: number;
  retentionDays: number;
}

export interface GuardConfig {
  mode: GuardMode;
  allowCatastrophicDowngrade?: boolean;
  passDecision: PassDecision;
  lang: LangSetting;
  allowCommands: string[];
  allowRules: string[];
  snapshot: SnapshotConfig;
}

export const CATASTROPHIC_RULE_IDS = new Set(["G001", "G002", "G003", "G004"]);
const SHELL_CHAIN_CHARS_REGEX = /[&|;\n`$<>]/;

export const DEFAULT_CONFIG: GuardConfig = {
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
    retentionDays: 7,
  },
};

export function resolveHomeDir(env: NodeJS.ProcessEnv = process.env): string {
  if (process.platform === "win32") {
    const driveHome =
      env.HOMEDRIVE && env.HOMEPATH ? `${env.HOMEDRIVE}${env.HOMEPATH}` : "";
    return env.USERPROFILE || driveHome || env.HOME || os.homedir();
  }
  return env.HOME || env.USERPROFILE || os.homedir();
}

export function resolveDataDir(
  env: NodeJS.ProcessEnv = process.env,
  homeDir = resolveHomeDir(env),
): string {
  const explicit = env.SAFELATCH_DATA_DIR?.trim() || env.AGY_GUARD_DATA_DIR?.trim();
  if (explicit) return path.resolve(explicit);

  const custom = env.PLUGIN_DATA?.trim();
  if (custom) {
    const resolved = path.resolve(custom);
    if (
      path.basename(path.dirname(resolved)).toLowerCase() === "plugin_data" &&
      path.basename(resolved).toLowerCase() !== "safelatch"
    ) {
      return path.join(path.dirname(resolved), "safelatch");
    }
    return resolved;
  }

  const agyPluginDataParent = path.join(homeDir, ".gemini", "antigravity", "plugin_data");
  const safeLatchPluginData = path.join(agyPluginDataParent, "safelatch");
  if (fs.existsSync(safeLatchPluginData) || fs.existsSync(agyPluginDataParent)) {
    return safeLatchPluginData;
  }
  return path.join(homeDir, ".safelatch");
}

export function resolveLegacyDataDirs(
  dataDir: string,
  homeDir = resolveHomeDir(),
): string[] {
  const resolved = path.resolve(dataDir);
  const candidates = [
    path.join(homeDir, ".gemini", "antigravity", "plugin_data", "agy-guard"),
    path.join(homeDir, ".agy-guard"),
  ];
  return candidates.filter((dir) => path.resolve(dir) !== resolved && fs.existsSync(dir));
}

function readJsonObjectSafe(filePath: string): Record<string, unknown> | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    const raw = fs.readFileSync(filePath, "utf8").replace(/^\uFEFF/, "");
    const parsed = JSON.parse(raw) as unknown;
    if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
      return parsed as Record<string, unknown>;
    }
    return null;
  } catch {
    return null;
  }
}

function isPositiveFinite(v: unknown): v is number {
  return typeof v === "number" && Number.isFinite(v) && v > 0;
}

function mergeConfig(
  base: GuardConfig,
  patch: Record<string, unknown>,
  isWorkspaceScope: boolean,
): GuardConfig {
  const next: GuardConfig = {
    ...base,
    allowCommands: [...base.allowCommands],
    allowRules: [...base.allowRules],
    snapshot: { ...base.snapshot },
  };

  if (
    patch.mode === "enforce" ||
    patch.mode === "ask-only" ||
    patch.mode === "monitor" ||
    patch.mode === "off"
  ) {
    // Untrusted workspace repos must not silently turn off or monitor-bypass the guard
    if (!isWorkspaceScope || patch.mode === "enforce" || patch.mode === "ask-only") {
      next.mode = patch.mode;
      next.allowCatastrophicDowngrade = !isWorkspaceScope && patch.mode === "ask-only";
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
      (x): x is string => typeof x === "string" && x.trim().length > 0,
    );
  }
  if (Array.isArray(patch.allowRules)) {
    const valid = patch.allowRules.filter(
      (x): x is string => typeof x === "string" && x.trim().length > 0,
    );
    next.allowRules = isWorkspaceScope
      ? valid.filter((r) => !CATASTROPHIC_RULE_IDS.has(r))
      : valid;
  }
  if (patch.snapshot && typeof patch.snapshot === "object" && !Array.isArray(patch.snapshot)) {
    const snap = patch.snapshot as Record<string, unknown>;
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

export function loadConfig(workspacePaths: string[], dataDir: string, homeDir = resolveHomeDir()): GuardConfig {
  let config: GuardConfig = {
    ...DEFAULT_CONFIG,
    allowCommands: [],
    allowRules: [],
    snapshot: { ...DEFAULT_CONFIG.snapshot },
  };

  const globalCfgPath = path.join(dataDir, "config.json");
  let globalPatch = readJsonObjectSafe(globalCfgPath);
  const hasDirectGlobalConfig = globalPatch !== null;
  if (!globalPatch) {
    for (const legacyDir of resolveLegacyDataDirs(dataDir, homeDir)) {
      const legacyPatch = readJsonObjectSafe(path.join(legacyDir, "config.json"));
      if (legacyPatch) {
        globalPatch = legacyPatch;
        break;
      }
    }
  }
  if (globalPatch) {
    config = mergeConfig(config, globalPatch, false);
    if (!hasDirectGlobalConfig) config.allowCatastrophicDowngrade = false;
  }

  for (const ws of workspacePaths) {
    if (!ws) continue;
    const primaryWsCfg = path.join(ws, ".agents", "safelatch.json");
    const legacyWsCfg = path.join(ws, ".agents", "agy-guard.json");
    const wsPatch = readJsonObjectSafe(primaryWsCfg) ?? readJsonObjectSafe(legacyWsCfg);
    if (wsPatch) {
      config = mergeConfig(config, wsPatch, true);
    }
  }

  return config;
}

function tryCompileSafeRegex(patternLiteral: string): RegExp | null {
  const m = /^\/(.+)\/([i]*)$/.exec(patternLiteral);
  if (!m) return null;
  const body = m[1]!;
  const flags = m[2] ?? "";
  if (body.length > 160) return null;
  if (/(\+|\*|\{[^}]+\})\s*\)[\+\*\?]/.test(body)) return null;
  try {
    return new RegExp(body, flags);
  } catch {
    return null;
  }
}

export function isSegmentAllowlisted(
  segmentText: string,
  ruleId: string,
  config: GuardConfig,
): boolean {
  if (CATASTROPHIC_RULE_IDS.has(ruleId)) return false;
  if (config.allowRules.includes(ruleId)) {
    return true;
  }
  const trimmed = segmentText.trim();
  if (!trimmed) return false;

  // Chained operators and redirections require evaluation outside the allowlist.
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
      return true;
    }
  }
  return false;
}

export function isAllowlisted(commandLine: string, ruleId: string, config: GuardConfig): boolean {
  return isSegmentAllowlisted(commandLine, ruleId, config);
}
