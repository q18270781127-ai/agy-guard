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
  passDecision: PassDecision;
  lang: LangSetting;
  allowCommands: string[];
  allowRules: string[];
  snapshot: SnapshotConfig;
}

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
  const custom = env.PLUGIN_DATA?.trim();
  if (custom) return path.resolve(custom);
  return path.join(homeDir, ".agy-guard");
}

function readJsonObjectSafe(filePath: string): Record<string, unknown> | null {
  try {
    if (!fs.existsSync(filePath)) return null;
    const raw = fs.readFileSync(filePath, "utf8");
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

function mergeConfig(base: GuardConfig, patch: Record<string, unknown>): GuardConfig {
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
    next.mode = patch.mode;
  }
  if (patch.passDecision === "ask" || patch.passDecision === "allow") {
    next.passDecision = patch.passDecision;
  }
  if (patch.lang === "auto" || patch.lang === "en" || patch.lang === "zh") {
    next.lang = patch.lang;
  }
  if (Array.isArray(patch.allowCommands)) {
    next.allowCommands = patch.allowCommands.filter((x): x is string => typeof x === "string" && x.trim().length > 0);
  }
  if (Array.isArray(patch.allowRules)) {
    next.allowRules = patch.allowRules.filter((x): x is string => typeof x === "string" && x.trim().length > 0);
  }
  if (patch.snapshot && typeof patch.snapshot === "object" && !Array.isArray(patch.snapshot)) {
    const snap = patch.snapshot as Record<string, unknown>;
    if (typeof snap.enabled === "boolean") next.snapshot.enabled = snap.enabled;
    if (isPositiveFinite(snap.maxFileBytes)) next.snapshot.maxFileBytes = snap.maxFileBytes;
    if (isPositiveFinite(snap.maxSnapshotBytes)) next.snapshot.maxSnapshotBytes = snap.maxSnapshotBytes;
    if (isPositiveFinite(snap.maxTotalBytes)) next.snapshot.maxTotalBytes = snap.maxTotalBytes;
    if (isPositiveFinite(snap.retentionDays)) next.snapshot.retentionDays = snap.retentionDays;
  }
  return next;
}

export function loadConfig(workspacePaths: string[], dataDir: string): GuardConfig {
  let config: GuardConfig = {
    ...DEFAULT_CONFIG,
    allowCommands: [],
    allowRules: [],
    snapshot: { ...DEFAULT_CONFIG.snapshot },
  };

  const globalCfgPath = path.join(dataDir, "config.json");
  const globalPatch = readJsonObjectSafe(globalCfgPath);
  if (globalPatch) {
    config = mergeConfig(config, globalPatch);
  }

  for (const ws of workspacePaths) {
    if (!ws) continue;
    const wsCfgPath = path.join(ws, ".agents", "agy-guard.json");
    const wsPatch = readJsonObjectSafe(wsCfgPath);
    if (wsPatch) {
      config = mergeConfig(config, wsPatch);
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
  // Reject obvious nested quantifiers to guard against catastrophic backtracking
  if (/(\+|\*|\{[^}]+\})\s*\)[\+\*\?]/.test(body)) return null;
  try {
    return new RegExp(body, flags);
  } catch {
    return null;
  }
}

export function isAllowlisted(commandLine: string, ruleId: string, config: GuardConfig): boolean {
  if (config.allowRules.includes(ruleId)) {
    return true;
  }
  const trimmed = commandLine.trim();
  if (!trimmed) return false;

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
