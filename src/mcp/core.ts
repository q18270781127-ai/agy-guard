import path from "node:path";
import type { Readable, Writable } from "node:stream";
import { runAudit } from "../audit/index.js";
import { formatAuditReport } from "../audit/report.js";
import { loadConfig, resolveDataDir, resolveHomeDir } from "../config.js";
import type { PathContext } from "../guard/paths.js";
import { evaluateCommand } from "../guard/rules.js";
import { formatDecisionReason } from "../i18n.js";
import { diffSnapshot, listSnapshots } from "../snapshot/store.js";

export interface McpToolDef {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
}

interface JsonRpcRequest {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
}

export interface McpRuntimeContext {
  cwd?: string;
  homeDir?: string;
  dataDir?: string;
  env?: NodeJS.ProcessEnv;
}

const SUPPORTED_PROTOCOL_VERSIONS = new Set([
  "2025-11-25",
  "2025-06-18",
  "2025-03-26",
  "2024-11-05",
]);
const DEFAULT_PROTOCOL_VERSION = "2025-03-26";

export const MCP_TOOLS: McpToolDef[] = [
  {
    name: "agy_guard_check",
    description:
      "Dry-run evaluate a shell command against agy-guard rules without executing it.",
    inputSchema: {
      type: "object",
      properties: {
        command: { type: "string", description: "Shell command line to evaluate." },
        cwd: { type: "string", description: "Optional workspace directory." },
      },
      required: ["command"],
    },
  },
  {
    name: "agy_guard_audit",
    description:
      "Run a read-only offline security audit on installed Antigravity plugins, hooks, MCP configs, rules, and skills.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Optional specific plugin/repo path to audit." },
        cwd: { type: "string", description: "Optional workspace root to include .agents/." },
        format: {
          type: "string",
          enum: ["table", "json", "md"],
          description: "Output format (default: json).",
        },
      },
    },
  },
  {
    name: "agy_guard_snapshots",
    description: "List pre-write/pre-delete local file snapshots for a workspace.",
    inputSchema: {
      type: "object",
      properties: {
        cwd: { type: "string", description: "Workspace root path." },
      },
    },
  },
  {
    name: "agy_guard_diff",
    description: "Show line diff between a recorded snapshot and current workspace files.",
    inputSchema: {
      type: "object",
      properties: {
        id: { type: "string", description: "Snapshot ID from agy_guard_snapshots." },
        cwd: { type: "string", description: "Workspace root path." },
      },
      required: ["id"],
    },
  },
];

export function handleToolCall(
  name: string,
  args: Record<string, unknown>,
  runtime: McpRuntimeContext = {},
): { text: string; isError?: boolean } {
  const env = runtime.env ?? process.env;
  const homeDir = runtime.homeDir ?? resolveHomeDir(env);
  const dataDir = runtime.dataDir ?? resolveDataDir(env, homeDir);
  const cwd = path.resolve(
    typeof args.cwd === "string" && args.cwd.trim() ? args.cwd : runtime.cwd ?? process.cwd(),
  );

  if (name === "agy_guard_check") {
    const command = typeof args.command === "string" ? args.command.trim() : "";
    if (!command) {
      return { text: "Missing required argument: command", isError: true };
    }
    const ctx: PathContext = { cwd, workspacePaths: [cwd], homeDir };
    const config = loadConfig([cwd], dataDir);
    const match = evaluateCommand(command, ctx);
    const result = match
      ? {
          decision: match.decision,
          ruleId: match.ruleId,
          reason: formatDecisionReason(match, config, env),
        }
      : { decision: config.passDecision, ruleId: null, reason: null };
    return { text: JSON.stringify(result, null, 2) };
  }

  if (name === "agy_guard_audit") {
    const targetPath = typeof args.path === "string" && args.path.trim() ? args.path : undefined;
    const fmt = args.format === "table" || args.format === "md" ? args.format : "json";
    const report = runAudit({ path: targetPath, workspacePath: cwd, homeDir });
    return { text: formatAuditReport(report, fmt, false) };
  }

  if (name === "agy_guard_snapshots") {
    const snaps = listSnapshots(cwd, dataDir).map((s) => ({
      id: s.id,
      createdAt: s.createdAt,
      toolName: s.toolName,
      command: s.command,
      files: s.files.length,
    }));
    return { text: JSON.stringify(snaps, null, 2) };
  }

  if (name === "agy_guard_diff") {
    const id = typeof args.id === "string" ? args.id.trim() : "";
    if (!id) {
      return { text: "Missing required argument: id", isError: true };
    }
    try {
      return { text: diffSnapshot(cwd, dataDir, id) };
    } catch (err) {
      return { text: String(err), isError: true };
    }
  }

  return { text: `Unknown tool "${name}".`, isError: true };
}

export function processJsonRpcRequest(
  req: JsonRpcRequest,
  runtime: McpRuntimeContext = {},
): Record<string, unknown> | null {
  const method = req.method ?? "";
  const id = req.id ?? null;

  // Notifications have no id and expect no response
  if (req.id === undefined && method.startsWith("notifications/")) {
    return null;
  }

  if (method === "initialize") {
    const clientVersion =
      typeof req.params?.protocolVersion === "string" ? req.params.protocolVersion : "";
    const protocolVersion = SUPPORTED_PROTOCOL_VERSIONS.has(clientVersion)
      ? clientVersion
      : DEFAULT_PROTOCOL_VERSION;
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion,
        capabilities: { tools: { listChanged: false } },
        serverInfo: { name: "agy-guard", version: "0.1.0" },
      },
    };
  }

  if (method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: MCP_TOOLS },
    };
  }

  if (method === "tools/call") {
    const params = req.params ?? {};
    const toolName = typeof params.name === "string" ? params.name : "";
    const toolArgs =
      params.arguments && typeof params.arguments === "object" && !Array.isArray(params.arguments)
        ? (params.arguments as Record<string, unknown>)
        : {};
    const out = handleToolCall(toolName, toolArgs, runtime);
    return {
      jsonrpc: "2.0",
      id,
      result: {
        content: [{ type: "text", text: out.text }],
        isError: Boolean(out.isError),
      },
    };
  }

  if (req.id === undefined) return null;
  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${method}` },
  };
}

export function startMcpStdioLoop(
  stdin: Readable = process.stdin,
  stdout: Writable = process.stdout,
  runtime: McpRuntimeContext = {},
): void {
  let buffer = Buffer.alloc(0);

  const sendMessage = (msg: Record<string, unknown>, useContentLength: boolean) => {
    const json = JSON.stringify(msg);
    if (useContentLength) {
      const len = Buffer.byteLength(json, "utf8");
      stdout.write(`Content-Length: ${len}\r\n\r\n${json}`);
    } else {
      stdout.write(`${json}\n`);
    }
  };

  const handlePayload = (rawJson: string, useContentLength: boolean) => {
    const trimmed = rawJson.trim();
    if (!trimmed) return;
    try {
      const parsed = JSON.parse(trimmed) as JsonRpcRequest;
      const resp = processJsonRpcRequest(parsed, runtime);
      if (resp) sendMessage(resp, useContentLength);
    } catch {
      sendMessage(
        { jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } },
        useContentLength,
      );
    }
  };

  stdin.on("data", (chunk: Buffer | string) => {
    const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : chunk;
    buffer = Buffer.concat([buffer, buf]);

    while (buffer.length > 0) {
      const str = buffer.toString("utf8");
      if (/^Content-Length:/i.test(str.trimStart())) {
        const headerEnd = buffer.indexOf("\r\n\r\n");
        const altHeaderEnd = headerEnd === -1 ? buffer.indexOf("\n\n") : -1;
        const sepIdx = headerEnd !== -1 ? headerEnd : altHeaderEnd;
        const sepLen = headerEnd !== -1 ? 4 : 2;
        if (sepIdx === -1) break;

        const headerText = buffer.subarray(0, sepIdx).toString("utf8");
        const m = /Content-Length:\s*(\d+)/i.exec(headerText);
        if (!m) {
          buffer = buffer.subarray(sepIdx + sepLen);
          continue;
        }
        const contentLen = Number.parseInt(m[1]!, 10);
        const bodyStart = sepIdx + sepLen;
        if (buffer.length < bodyStart + contentLen) break;

        const body = buffer.subarray(bodyStart, bodyStart + contentLen).toString("utf8");
        buffer = buffer.subarray(bodyStart + contentLen);
        handlePayload(body, true);
      } else {
        const nlIdx = buffer.indexOf("\n");
        if (nlIdx === -1) break;
        const line = buffer.subarray(0, nlIdx).toString("utf8");
        buffer = buffer.subarray(nlIdx + 1);
        handlePayload(line, false);
      }
    }
  });
}
