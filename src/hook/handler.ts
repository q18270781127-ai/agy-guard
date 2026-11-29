import path from "node:path";
import {
  isAllowlisted,
  loadConfig,
  resolveDataDir,
  resolveHomeDir,
  type GuardConfig,
  type PassDecision,
} from "../config.js";
import type { PathContext } from "../guard/paths.js";
import { evaluateCommand, evaluateFileWrite, type GuardMatch } from "../guard/rules.js";
import { formatDecisionReason } from "../i18n.js";
import { appendLog } from "../log.js";
import { capturePreToolSnapshot, gcSnapshots } from "../snapshot/store.js";

export interface HookInputPayload {
  hookEventName?: string;
  conversationId?: string;
  cwd?: string;
  workspacePaths?: string[];
  artifactDirectoryPath?: string;
  stepIdx?: number;
  toolCall?: {
    id?: string;
    name?: string;
    args?: Record<string, unknown>;
  };
}

export interface PreToolUseOutput {
  decision: "deny" | "force_ask" | "ask" | "allow";
  reason?: string;
}

export interface HookRuntimeOptions {
  env?: NodeJS.ProcessEnv;
  homeDir?: string;
  dataDir?: string;
  onPreWriteSnapshot?: (args: {
    toolName: string;
    commandLine?: string;
    fileTargets: string[];
    ctx: PathContext;
    config: GuardConfig;
    dataDir: string;
    conversationId?: string;
    stepIdx?: number;
  }) => string | undefined;
  onSessionStartGc?: (dataDir: string, config: GuardConfig) => void;
}

function buildPathContext(payload: HookInputPayload, homeDir: string): PathContext {
  const cwd = typeof payload.cwd === "string" && payload.cwd.trim() ? payload.cwd : process.cwd();
  const workspacePaths = Array.isArray(payload.workspacePaths)
    ? payload.workspacePaths.filter((x): x is string => typeof x === "string" && x.trim().length > 0)
    : [];
  if (workspacePaths.length === 0) {
    workspacePaths.push(cwd);
  }
  const artifactDir =
    typeof payload.artifactDirectoryPath === "string" && payload.artifactDirectoryPath.trim()
      ? payload.artifactDirectoryPath
      : undefined;

  return { cwd, workspacePaths, homeDir, artifactDir };
}

function extractFileTargets(toolName: string, args: Record<string, unknown>, baseCwd: string): string[] {
  if (toolName === "write_file" || toolName === "edit_file") {
    const p = args.Path ?? args.path;
    return typeof p === "string" && p.trim() ? [p] : [];
  }
  if (toolName === "mcp_agy-fast_fast_apply_edits") {
    const editCwd = typeof args.cwd === "string" && args.cwd.trim() ? args.cwd : baseCwd;
    const edits = Array.isArray(args.edits) ? args.edits : [];
    const out: string[] = [];
    for (const item of edits) {
      if (item && typeof item === "object") {
        const p = (item as Record<string, unknown>).path;
        if (typeof p === "string" && p.trim()) {
          out.push(path.isAbsolute(p) ? p : path.resolve(editCwd, p));
        }
      }
    }
    return out;
  }
  return [];
}

export function handleSessionStartPayload(
  payload: HookInputPayload,
  opts: HookRuntimeOptions = {},
): Record<string, never> {
  const env = opts.env ?? process.env;
  const homeDir = opts.homeDir ?? resolveHomeDir(env);
  const dataDir = opts.dataDir ?? resolveDataDir(env, homeDir);
  try {
    const ctx = buildPathContext(payload, homeDir);
    const config = loadConfig(ctx.workspacePaths, dataDir);
    if (opts.onSessionStartGc) {
      opts.onSessionStartGc(dataDir, config);
    } else {
      gcSnapshots(dataDir, config);
    }
    appendLog(dataDir, {
      t: new Date().toISOString(),
      event: "SessionStart",
      mode: config.mode,
    });
  } catch (err) {
    appendLog(dataDir, {
      t: new Date().toISOString(),
      event: "SessionStart",
      error: String(err),
    });
  }
  return {};
}

export function handlePreToolUsePayload(
  payload: HookInputPayload,
  opts: HookRuntimeOptions = {},
): PreToolUseOutput {
  const start = performance.now();
  const env = opts.env ?? process.env;
  const homeDir = opts.homeDir ?? resolveHomeDir(env);
  const dataDir = opts.dataDir ?? resolveDataDir(env, homeDir);
  let fallbackPass: PassDecision = "ask";

  try {
    const ctx = buildPathContext(payload, homeDir);
    const config = loadConfig(ctx.workspacePaths, dataDir);
    fallbackPass = config.passDecision;

    if (config.mode === "off") {
      return { decision: config.passDecision };
    }

    const toolName = payload.toolCall?.name ?? "";
    const args = payload.toolCall?.args && typeof payload.toolCall.args === "object"
      ? payload.toolCall.args
      : {};

    let commandLine: string | undefined;
    let fileTargets: string[] = [];
    let match: GuardMatch | null = null;

    if (toolName === "run_command") {
      commandLine = typeof args.CommandLine === "string" ? args.CommandLine : "";
      if (commandLine) {
        match = evaluateCommand(commandLine, ctx);
        if (match && isAllowlisted(commandLine, match.ruleId, config)) {
          match = null;
        }
      }
    } else {
      fileTargets = extractFileTargets(toolName, args, ctx.cwd);
      if (fileTargets.length > 0) {
        match = evaluateFileWrite(fileTargets, ctx);
        if (match && config.allowRules.includes(match.ruleId)) {
          match = null;
        }
      }
    }

    let finalDecision: PreToolUseOutput["decision"] = config.passDecision;
    let reason: string | undefined;

    if (match) {
      if (config.mode === "enforce") {
        finalDecision = match.decision;
        reason = formatDecisionReason(match, config, env);
      } else if (config.mode === "ask-only") {
        finalDecision = "force_ask";
        reason = formatDecisionReason(match, config, env);
      } else if (config.mode === "monitor") {
        finalDecision = config.passDecision;
      }
    }

    let snapshotId: string | undefined;
    if (finalDecision !== "deny" && config.snapshot.enabled) {
      const snapFn = opts.onPreWriteSnapshot ?? capturePreToolSnapshot;
      snapshotId = snapFn({
        toolName,
        commandLine,
        fileTargets,
        ctx,
        config,
        dataDir,
        conversationId: payload.conversationId,
        stepIdx: payload.stepIdx,
      });
    }

    appendLog(dataDir, {
      t: new Date().toISOString(),
      event: "PreToolUse",
      toolName,
      decision: finalDecision,
      ruleId: match?.ruleId,
      mode: config.mode,
      command: commandLine ?? (fileTargets.length ? fileTargets.join(", ") : undefined),
      snapshotId,
      ms: Math.round(performance.now() - start),
    });

    return reason ? { decision: finalDecision, reason } : { decision: finalDecision };
  } catch (err) {
    appendLog(dataDir, {
      t: new Date().toISOString(),
      event: "PreToolUse",
      decision: fallbackPass,
      error: String(err),
      ms: Math.round(performance.now() - start),
    });
    return { decision: fallbackPass };
  }
}
