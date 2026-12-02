import {
  CATASTROPHIC_RULE_IDS,
  loadConfig,
  resolveDataDir,
  resolveHomeDir,
  type GuardConfig,
  type PassDecision,
} from "../config.js";
import { resolveTargetPath, type PathContext } from "../guard/paths.js";
import { evaluateCommand, evaluateFileWrite, type GuardMatch } from "../guard/rules.js";
import { resolveEffectiveDecision } from "../i18n.js";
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
  parseError?: string;
  protectedPaths?: string[];
  protectedRoots?: string[];
  claudeSettingsDirs?: string[];
  onPreWriteSnapshot?: (args: {
    toolName: string;
    commandLine?: string;
    commandLines?: string[];
    fileTargets: string[];
    ctx: PathContext;
    config: GuardConfig;
    dataDir: string;
    conversationId?: string;
    stepIdx?: number;
  }) => string | undefined;
  onSessionStartGc?: (dataDir: string, config: GuardConfig) => void;
}

function buildPathContext(
  payload: HookInputPayload,
  homeDir: string,
  env: NodeJS.ProcessEnv = process.env,
): PathContext {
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

  return { cwd, workspacePaths, homeDir, artifactDir, env };
}

function parseEditsArray(rawEdits: unknown): unknown[] {
  if (Array.isArray(rawEdits)) return rawEdits;
  if (typeof rawEdits === "string") {
    try {
      const parsed = JSON.parse(rawEdits) as unknown;
      return Array.isArray(parsed) ? parsed : [];
    } catch {
      return [];
    }
  }
  return [];
}

function extractFileTargets(toolName: string, args: Record<string, unknown>, ctx: PathContext): string[] {
  if (toolName === "write_file" || toolName === "edit_file") {
    const p = args.Path ?? args.path;
    return typeof p === "string" && p.trim() ? [p] : [];
  }
  if (toolName === "mcp_agy-fast_fast_apply_edits") {
    const editCwdRaw = typeof args.cwd === "string" && args.cwd.trim() ? args.cwd : ctx.cwd;
    const editCwd = resolveTargetPath(editCwdRaw, ctx);
    const editCtx: PathContext = { ...ctx, cwd: editCwd };
    const edits = parseEditsArray(args.edits);
    const out: string[] = [];
    for (const item of edits) {
      if (item && typeof item === "object") {
        const p = (item as Record<string, unknown>).path;
        if (typeof p === "string" && p.trim()) {
          out.push(resolveTargetPath(p, editCtx));
        }
      }
    }
    return out;
  }
  return [];
}

function extractCommandLines(toolName: string, args: Record<string, unknown>): string[] {
  if (toolName === "run_command") {
    const cmd = typeof args.CommandLine === "string" ? args.CommandLine.trim() : "";
    return cmd ? [cmd] : [];
  }
  if (toolName === "mcp_agy-fast_fast_apply_edits") {
    const verify = typeof args.verify === "string" ? args.verify.trim() : "";
    return verify ? [verify] : [];
  }
  if (toolName === "mcp_agy-fast_fast_run_checks") {
    const commands = Array.isArray(args.commands) ? args.commands : [];
    const out: string[] = [];
    for (const item of commands) {
      if (item && typeof item === "object") {
        const cmd = (item as Record<string, unknown>).command;
        if (typeof cmd === "string" && cmd.trim()) {
          out.push(cmd.trim());
        }
      }
    }
    return out;
  }
  return [];
}

function unwrapToolCall(payload: HookInputPayload): { toolName: string; args: Record<string, unknown> } {
  const rawName = payload.toolCall?.name ?? "";
  const rawArgs =
    payload.toolCall?.args && typeof payload.toolCall.args === "object"
      ? payload.toolCall.args
      : {};
  if (rawName === "call_mcp_tool") {
    let innerName = typeof rawArgs.ToolName === "string" ? rawArgs.ToolName : rawName;
    const serverName = typeof rawArgs.ServerName === "string" ? rawArgs.ServerName : "";
    if (serverName === "agy-fast_fast" && !innerName.startsWith("mcp_agy-fast_fast_")) {
      innerName = `mcp_agy-fast_fast_${innerName}`;
    }
    let innerArgs: Record<string, unknown> = {};
    if (rawArgs.Arguments && typeof rawArgs.Arguments === "object") {
      innerArgs = rawArgs.Arguments as Record<string, unknown>;
    } else if (typeof rawArgs.Arguments === "string") {
      try {
        const parsed = JSON.parse(rawArgs.Arguments) as unknown;
        if (parsed && typeof parsed === "object" && !Array.isArray(parsed)) {
          innerArgs = parsed as Record<string, unknown>;
        }
      } catch {
        // Ignore malformed inner args
      }
    }
    return { toolName: innerName, args: innerArgs };
  }
  return { toolName: rawName, args: rawArgs };
}

export function handleSessionStartPayload(
  payload: HookInputPayload,
  opts: HookRuntimeOptions = {},
): Record<string, never> {
  const env = opts.env ?? process.env;
  const homeDir = opts.homeDir ?? resolveHomeDir(env);
  const dataDir = opts.dataDir ?? resolveDataDir(env, homeDir);
  try {
    const ctx = buildPathContext(payload, homeDir, env);
    const config = loadConfig(ctx.workspacePaths, dataDir, homeDir);
    if (opts.onSessionStartGc) {
      opts.onSessionStartGc(dataDir, config);
    } else {
      gcSnapshots(dataDir, config);
    }
    appendLog(dataDir, {
      t: new Date().toISOString(),
      event: "SessionStart",
      mode: config.mode,
      error: opts.parseError,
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
    const ctx = buildPathContext(payload, homeDir, env);
    const config = loadConfig(ctx.workspacePaths, dataDir, homeDir);
    fallbackPass = config.passDecision;

    if (opts.parseError) {
      appendLog(dataDir, {
        t: new Date().toISOString(),
        event: "PreToolUse",
        decision: fallbackPass,
        mode: config.mode,
        error: opts.parseError,
        ms: Math.round(performance.now() - start),
      });
      return { decision: fallbackPass };
    }

    if (config.mode === "off") {
      return { decision: config.passDecision };
    }

    const { toolName, args } = unwrapToolCall(payload);
    const commandLines = extractCommandLines(toolName, args);
    const fileTargets = extractFileTargets(toolName, args, ctx);

    ctx.protectedPaths = opts.protectedPaths;
    ctx.protectedRoots = opts.protectedRoots;
    ctx.claudeSettingsDirs = opts.claudeSettingsDirs;
    let match: GuardMatch | null = null;
    for (const cmdLine of commandLines) {
      const m = evaluateCommand(cmdLine, ctx, config);
      if (!m) continue;
      if (m.decision === "deny") {
        match = m;
        break;
      }
      if (!match) match = m;
    }

    if (fileTargets.length > 0 && (!match || match.decision !== "deny")) {
      const fm = evaluateFileWrite(fileTargets, ctx);
      if (fm && (CATASTROPHIC_RULE_IDS.has(fm.ruleId) || !config.allowRules.includes(fm.ruleId))) {
        if (!match || fm.decision === "deny") match = fm;
      }
    }

    const resolved = resolveEffectiveDecision(match, config, env);
    const finalDecision = resolved.decision;
    const reason = resolved.reason ?? undefined;

    let snapshotId: string | undefined;
    if (finalDecision !== "deny" && config.snapshot.enabled) {
      const snapFn = opts.onPreWriteSnapshot ?? capturePreToolSnapshot;
      try {
        snapshotId = snapFn({
          toolName,
          commandLine: commandLines.join(" && ") || undefined,
          commandLines,
          fileTargets,
          ctx,
          config,
          dataDir,
          conversationId: payload.conversationId,
          stepIdx: payload.stepIdx,
        });
      } catch (err) {
        appendLog(dataDir, {
          t: new Date().toISOString(),
          event: "SnapshotError",
          toolName,
          decision: finalDecision,
          ruleId: match?.ruleId,
          error: String(err),
        });
      }
    }

    appendLog(dataDir, {
      t: new Date().toISOString(),
      event: "PreToolUse",
      toolName,
      decision: finalDecision,
      ruleId: match?.ruleId,
      mode: config.mode,
      command: commandLines.join(" && ") || (fileTargets.length ? fileTargets.join(", ") : undefined),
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
