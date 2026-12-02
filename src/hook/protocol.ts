import path from "node:path";
import { resolveHomeDir } from "../config.js";
import { handlePreToolUsePayload, type HookInputPayload, type HookRuntimeOptions } from "./handler.js";

type Host = "antigravity" | "claude-code" | "cursor";
type AdapterOptions = HookRuntimeOptions & { mode?: string; entrypoint?: string };

function cursorMode(mode?: string): boolean {
  return mode === "cursor-before-shell" || mode === "cursor-before-mcp";
}

export function detectHostProtocol(payload: Record<string, unknown>, mode?: string): Host {
  if (mode === "claude-pre-tool-use") return "claude-code";
  if (cursorMode(mode)) return "cursor";
  if (payload.hookEventName !== undefined || payload.toolCall !== undefined) return "antigravity";
  if (payload.hook_event_name === "PreToolUse" && typeof payload.tool_name === "string") return "claude-code";
  if (payload.hook_event_name === "beforeShellExecution" || payload.hook_event_name === "beforeMCPExecution") return "cursor";
  return "antigravity";
}

export function hookFailureResponse(mode: string, reason: string) {
  if (mode === "session-start") return {};
  if (mode === "claude-pre-tool-use") {
    return { hookSpecificOutput: { hookEventName: "PreToolUse", permissionDecision: "ask", permissionDecisionReason: reason } };
  }
  if (cursorMode(mode)) return { permission: "ask", user_message: reason, agent_message: reason };
  return { decision: "ask", reason };
}

export function handleHostPreToolUse(payload: Record<string, unknown>, opts: AdapterOptions = {}) {
  const host = detectHostProtocol(payload, opts.mode);
  if (host === "antigravity") return handlePreToolUsePayload(payload as HookInputPayload, opts);

  const env = opts.env ?? process.env;
  const homeDir = opts.homeDir ?? resolveHomeDir(env);
  const workspacePaths = Array.isArray(payload.workspace_roots)
    ? payload.workspace_roots.filter((entry): entry is string => typeof entry === "string" && path.isAbsolute(entry))
    : [];
  const cwd = typeof payload.cwd === "string" && path.isAbsolute(payload.cwd)
    ? payload.cwd : workspacePaths[0] ?? process.cwd();
  const roots = workspacePaths.length ? workspacePaths : [cwd];
  const normalized: HookInputPayload = {
    cwd,
    workspacePaths: roots,
    conversationId: typeof payload.session_id === "string" ? payload.session_id : undefined,
  };
  const protectedPaths = [...(opts.protectedPaths ?? [])];
  const protectedRoots = [...(opts.protectedRoots ?? [])];
  if (opts.entrypoint) {
    const root = path.resolve(path.dirname(opts.entrypoint), "..");
    protectedRoots.push(root);
    protectedPaths.push(path.join(root, "scripts", "hook.mjs"), path.join(root, "dist", "hook.mjs"));
  }

  if (host === "claude-code") {
    const tool = payload.tool_name;
    const input = payload.tool_input && typeof payload.tool_input === "object"
      ? payload.tool_input as Record<string, unknown> : {};
    if (tool === "Bash") normalized.toolCall = { name: "run_command", args: { CommandLine: input.command } };
    else if (tool === "Write" || tool === "Edit" || tool === "MultiEdit" || tool === "NotebookEdit") {
      normalized.toolCall = { name: "edit_file", args: { Path: input.file_path ?? input.notebook_path } };
    }
    const claudeSettingsDirs = [env.CLAUDE_CONFIG_DIR?.trim() ? path.resolve(env.CLAUDE_CONFIG_DIR) : path.join(homeDir, ".claude"),
      ...roots.map((root) => path.join(root, ".claude"))];
    const match = handlePreToolUsePayload(normalized, { ...opts, homeDir, protectedPaths, protectedRoots, claudeSettingsDirs });
    const permission = match.decision === "force_ask" ? "ask" : match.decision;
    if (!match.reason && permission === "ask") return {};
    return { hookSpecificOutput: {
      hookEventName: "PreToolUse",
      permissionDecision: permission,
      ...(match.reason ? { permissionDecisionReason: match.reason } : {}),
    } };
  }

  protectedPaths.push(path.join(homeDir, ".cursor", "hooks.json"), ...roots.map((root) => path.join(root, ".cursor", "hooks.json")));
  const isMcp = opts.mode === "cursor-before-mcp" || payload.hook_event_name === "beforeMCPExecution";
  if (typeof payload.command === "string") {
    normalized.toolCall = { name: "run_command", args: { CommandLine: payload.command } };
  }
  // Inspect stdio launcher metadata without treating it as an upcoming file mutation.
  const match = handlePreToolUsePayload(normalized, {
    ...opts, homeDir, protectedPaths, protectedRoots,
    ...(isMcp ? { onPreWriteSnapshot: () => undefined } : {}),
  });
  return {
    permission: match.decision === "force_ask" ? "ask" : match.decision === "deny" ? "deny" : "allow",
    ...(match.reason ? { user_message: match.reason, agent_message: match.reason } : {}),
  };
}
