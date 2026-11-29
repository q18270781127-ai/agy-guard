import path from "node:path";
import { handleAuditCli } from "../audit/index.js";
import { loadConfig, resolveDataDir, resolveHomeDir } from "../config.js";
import type { PathContext } from "../guard/paths.js";
import { evaluateCommand } from "../guard/rules.js";
import { formatDecisionReason } from "../i18n.js";
import { diffSnapshot, listSnapshots, restoreSnapshot } from "../snapshot/store.js";

export interface CliResult {
  exitCode: number;
  stdout: string;
  stderr: string;
}

export interface CliOptions {
  cwd?: string;
  dataDir?: string;
  homeDir?: string;
  env?: NodeJS.ProcessEnv;
}

export type AuditHandler = (args: string[], opts: CliOptions) => CliResult;

let registeredAuditHandler: AuditHandler | null = null;

export function registerAuditHandler(handler: AuditHandler): void {
  registeredAuditHandler = handler;
}

function getFlagValue(args: string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  if (idx !== -1 && idx + 1 < args.length) {
    return args[idx + 1];
  }
  return undefined;
}

function formatHelp(): string {
  return [
    "agy-guard 0.1.0 — Local safety net for Google Antigravity",
    "",
    "Usage:",
    "  agy-guard check <command> [--json]           Dry-run evaluate a shell command",
    "  agy-guard snapshots [--workspace <dir>] [--json]",
    "                                               List pre-write/pre-delete snapshots",
    "  agy-guard diff <id> [--workspace <dir>]      Show diff between snapshot and workspace",
    "  agy-guard restore <id> [--file <rel>] [--dry-run] [--yes]",
    "                                               Restore files from a snapshot",
    "  agy-guard audit [--path <dir>] [--json|--md] [--fail-on <severity>]",
    "                                               Offline read-only plugin/config audit",
    "  agy-guard status                             Show active configuration and data dir",
    "  agy-guard --help | --version",
  ].join("\n");
}

export function runCli(argv: string[], opts: CliOptions = {}): CliResult {
  const env = opts.env ?? process.env;
  const homeDir = opts.homeDir ?? resolveHomeDir(env);
  const dataDir = opts.dataDir ?? resolveDataDir(env, homeDir);
  const cwd = path.resolve(opts.cwd ?? process.cwd());

  const cmd = argv[0];
  if (!cmd || cmd === "-h" || cmd === "--help" || cmd === "help") {
    return { exitCode: 0, stdout: `${formatHelp()}\n`, stderr: "" };
  }
  if (cmd === "-v" || cmd === "--version") {
    return { exitCode: 0, stdout: "0.1.0\n", stderr: "" };
  }

  const rest = argv.slice(1);
  const jsonMode = rest.includes("--json");

  if (cmd === "status") {
    const config = loadConfig([cwd], dataDir);
    const out = { version: "0.1.0", cwd, dataDir, config };
    return { exitCode: 0, stdout: `${JSON.stringify(out, null, 2)}\n`, stderr: "" };
  }

  if (cmd === "check") {
    const cmdTokens = rest.filter((a) => a !== "--json");
    const commandLine = cmdTokens.join(" ").trim();
    if (!commandLine) {
      return { exitCode: 1, stdout: "", stderr: "Usage: agy-guard check <command> [--json]\n" };
    }
    const ctx: PathContext = { cwd, workspacePaths: [cwd], homeDir };
    const config = loadConfig([cwd], dataDir);
    const match = config.mode === "off" ? null : evaluateCommand(commandLine, ctx, config);
    const effectiveDecision =
      match && config.mode === "ask-only"
        ? "force_ask"
        : match && config.mode === "monitor"
          ? config.passDecision
          : match
            ? match.decision
            : config.passDecision;
    const result = match && config.mode !== "monitor"
      ? {
          decision: effectiveDecision,
          ruleId: match.ruleId,
          reason: formatDecisionReason(match, config, env),
        }
      : { decision: config.passDecision, ruleId: null, reason: null };

    const stdout = jsonMode
      ? `${JSON.stringify(result, null, 2)}\n`
      : match && config.mode !== "monitor"
        ? `${effectiveDecision.toUpperCase()} [${match.ruleId}]: ${result.reason}\n`
        : `OK (${config.passDecision})\n`;
    return { exitCode: match && config.mode !== "monitor" ? 2 : 0, stdout, stderr: "" };
  }

  if (cmd === "snapshots") {
    const ws = path.resolve(getFlagValue(rest, "--workspace") ?? cwd);
    const snaps = listSnapshots(ws, dataDir);
    if (jsonMode) {
      return { exitCode: 0, stdout: `${JSON.stringify(snaps, null, 2)}\n`, stderr: "" };
    }
    if (snaps.length === 0) {
      return { exitCode: 0, stdout: `No snapshots found for ${ws}\n`, stderr: "" };
    }
    const lines = snaps.map(
      (s) => `${s.id}  ${s.createdAt}  ${s.toolName}  (${s.files.length} file(s))${s.command ? `  ${s.command.slice(0, 60)}` : ""}`,
    );
    return { exitCode: 0, stdout: `${lines.join("\n")}\n`, stderr: "" };
  }

  if (cmd === "diff") {
    const wsFlagVal = getFlagValue(rest, "--workspace");
    const id = rest.find((a) => !a.startsWith("-") && a !== wsFlagVal);
    if (!id) {
      return { exitCode: 1, stdout: "", stderr: "Usage: agy-guard diff <id> [--workspace <dir>]\n" };
    }
    const ws = path.resolve(wsFlagVal ?? cwd);
    try {
      const diff = diffSnapshot(ws, dataDir, id);
      return { exitCode: 0, stdout: `${diff}\n`, stderr: "" };
    } catch (err) {
      return { exitCode: 1, stdout: "", stderr: `${String(err)}\n` };
    }
  }

  if (cmd === "restore") {
    const id = rest.find((a) => !a.startsWith("-") && a !== getFlagValue(rest, "--file") && a !== getFlagValue(rest, "--workspace"));
    if (!id) {
      return { exitCode: 1, stdout: "", stderr: "Usage: agy-guard restore <id> [--file <rel>] [--dry-run] [--yes]\n" };
    }
    const dryRun = rest.includes("--dry-run");
    const yes = rest.includes("--yes") || rest.includes("-y");
    if (!dryRun && !yes) {
      return {
        exitCode: 1,
        stdout: "",
        stderr: "Refusing to overwrite workspace without --yes (preview first with --dry-run).\n",
      };
    }
    const ws = path.resolve(getFlagValue(rest, "--workspace") ?? cwd);
    const file = getFlagValue(rest, "--file");
    try {
      const res = restoreSnapshot(ws, dataDir, id, { file, dryRun });
      return { exitCode: 0, stdout: `${JSON.stringify(res, null, 2)}\n`, stderr: "" };
    } catch (err) {
      return { exitCode: 1, stdout: "", stderr: `${String(err)}\n` };
    }
  }

  if (cmd === "audit") {
    const handler = registeredAuditHandler ?? handleAuditCli;
    return handler(rest, { cwd, dataDir, homeDir, env });
  }

  return { exitCode: 1, stdout: "", stderr: `Unknown command "${cmd}". Run "agy-guard --help".\n` };
}
