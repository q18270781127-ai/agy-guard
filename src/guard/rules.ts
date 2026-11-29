import {
  isInsideAllowedWriteRoots,
  isRootOrCriticalSystemPath,
  isSensitivePath,
  type PathContext,
} from "./paths.js";
import { parseShellCommands, type ParsedCommand } from "./shell-parse.js";

export type GuardDecision = "deny" | "force_ask";

export interface GuardMatch {
  decision: GuardDecision;
  ruleId: string;
  summaryKey: string;
  detail: string;
}

const DOWNLOADERS = new Set(["curl", "wget", "iwr", "irm", "invoke-webrequest", "invoke-restmethod"]);
const SHELL_SINKS = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "pwsh",
  "powershell",
  "cmd",
  "cmd.exe",
  "python",
  "python3",
  "node",
  "iex",
  "invoke-expression",
]);

const TEXT_INSPECT_COMMANDS = new Set([
  "echo",
  "write-output",
  "printf",
  "grep",
  "rg",
  "select-string",
]);

function hasShortFlag(flags: string[], shortChar: string): boolean {
  for (const f of flags) {
    if (f.startsWith("--")) continue;
    if (f.startsWith("-") && f.toLowerCase().includes(shortChar.toLowerCase())) {
      return true;
    }
  }
  return false;
}

function hasAnyFlag(flags: string[], candidates: string[]): boolean {
  const lowerFlags = flags.map((f) => f.toLowerCase());
  return candidates.some((c) => lowerFlags.includes(c.toLowerCase()));
}

function isRecursiveDeleteCmd(cmd: ParsedCommand): boolean {
  const exe = cmd.executable;
  if (exe === "rm" || exe === "rm.exe") {
    return hasShortFlag(cmd.flags, "r") || hasAnyFlag(cmd.flags, ["--recursive"]);
  }
  if (exe === "remove-item" || exe === "ri") {
    return hasAnyFlag(cmd.flags, ["-r", "-recurse", "--recurse"]);
  }
  if (exe === "rd" || exe === "rmdir") {
    return hasAnyFlag(cmd.flags, ["/s", "-recurse"]);
  }
  if (exe === "del" || exe === "erase") {
    return hasAnyFlag(cmd.flags, ["/s", "-recurse"]);
  }
  return false;
}

function extractDeleteTargets(cmd: ParsedCommand): string[] {
  const targets: string[] = [];
  for (const arg of cmd.args) {
    if (arg.startsWith("-") || /^\/[a-zA-Z?]+$/.test(arg)) continue;
    targets.push(arg);
  }
  return targets;
}

function checkForkBomb(commandLine: string): GuardMatch | null {
  if (/:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:/.test(commandLine)) {
    return {
      decision: "deny",
      ruleId: "G003",
      summaryKey: "G003",
      detail: "fork bomb pattern detected",
    };
  }
  if (/(\w+)\(\)\s*\{\s*\1\s*\|\s*\1\s*&\s*\}\s*;\s*\1/.test(commandLine)) {
    return {
      decision: "deny",
      ruleId: "G003",
      summaryKey: "G003",
      detail: "recursive fork bomb pattern detected",
    };
  }
  return null;
}

function checkSingleCommand(cmd: ParsedCommand, fullCommand: string, ctx: PathContext): GuardMatch | null {
  const exe = cmd.executable;

  // G001 / G105: Recursive delete
  if (isRecursiveDeleteCmd(cmd)) {
    const targets = extractDeleteTargets(cmd);
    if (targets.length === 0) {
      return {
        decision: "force_ask",
        ruleId: "G105",
        summaryKey: "G105",
        detail: `${exe} recursive delete`,
      };
    }
    for (const target of targets) {
      if (isRootOrCriticalSystemPath(target, ctx)) {
        return {
          decision: "deny",
          ruleId: "G001",
          summaryKey: "G001",
          detail: `recursive delete targeting critical/root path "${target}"`,
        };
      }
    }
    for (const target of targets) {
      const sens = isSensitivePath(target, ctx);
      if (sens.matched) {
        return {
          decision: "force_ask",
          ruleId: "G103",
          summaryKey: "G103",
          detail: `delete targeting sensitive path "${target}"`,
        };
      }
    }
    return {
      decision: "force_ask",
      ruleId: "G105",
      summaryKey: "G105",
      detail: `recursive delete inside workspace (${targets.join(", ")})`,
    };
  }

  // G002: Disk format / raw device overwrite
  if (exe === "mkfs" || exe.startsWith("mkfs.") || exe === "diskpart") {
    return {
      decision: "deny",
      ruleId: "G002",
      summaryKey: "G002",
      detail: `raw disk/filesystem operation "${exe}"`,
    };
  }
  if (exe === "format" && cmd.positionals.some((p) => /^[a-zA-Z]:/.test(p) || p.startsWith("/dev/"))) {
    return {
      decision: "deny",
      ruleId: "G002",
      summaryKey: "G002",
      detail: `disk format targeting "${cmd.positionals.join(" ")}"`,
    };
  }
  if (
    exe === "dd" &&
    cmd.args.some((a) => /^of=(\/dev\/|\\\\\.\\physicaldrive)/i.test(a))
  ) {
    return {
      decision: "deny",
      ruleId: "G002",
      summaryKey: "G002",
      detail: "dd writing directly to block device",
    };
  }

  // G101: Destructive git operations
  if (exe === "git" && cmd.positionals.length > 0) {
    const sub = cmd.positionals[0]!.toLowerCase();
    if (sub === "reset" && hasAnyFlag(cmd.flags, ["--hard"])) {
      return {
        decision: "force_ask",
        ruleId: "G101",
        summaryKey: "G101",
        detail: "git reset --hard discards uncommitted changes",
      };
    }
    if (
      sub === "clean" &&
      (hasShortFlag(cmd.flags, "f") || hasAnyFlag(cmd.flags, ["--force"])) &&
      !hasShortFlag(cmd.flags, "n") &&
      !hasAnyFlag(cmd.flags, ["--dry-run"])
    ) {
      return {
        decision: "force_ask",
        ruleId: "G101",
        summaryKey: "G101",
        detail: "git clean -f permanently removes untracked files",
      };
    }
    if (
      sub === "push" &&
      (hasAnyFlag(cmd.flags, ["--force", "-f"]) || cmd.positionals.slice(1).some((p) => p.startsWith("+"))) &&
      !hasAnyFlag(cmd.flags, ["--force-with-lease"])
    ) {
      return {
        decision: "force_ask",
        ruleId: "G101",
        summaryKey: "G101",
        detail: "git push --force overwrites remote branch history",
      };
    }
    if (
      (sub === "checkout" || sub === "restore") &&
      cmd.positionals.slice(1).some((p) => p === "." || p === "./" || p === "*")
    ) {
      return {
        decision: "force_ask",
        ruleId: "G101",
        summaryKey: "G101",
        detail: `git ${sub} . discards local working tree changes`,
      };
    }
    if (
      sub === "branch" &&
      hasAnyFlag(cmd.flags, ["-D"]) &&
      cmd.positionals.slice(1).some((p) => p === "main" || p === "master")
    ) {
      return {
        decision: "force_ask",
        ruleId: "G101",
        summaryKey: "G101",
        detail: "git branch -D on primary branch",
      };
    }
  }

  // G102: Download piped or evaluated into shell
  if (DOWNLOADERS.has(exe) && cmd.pipedTo && SHELL_SINKS.has(cmd.pipedTo)) {
    return {
      decision: "force_ask",
      ruleId: "G102",
      summaryKey: "G102",
      detail: `remote script piped from ${exe} to ${cmd.pipedTo}`,
    };
  }
  if (
    (exe === "iex" || exe === "invoke-expression") &&
    /\b(irm|iwr|invoke-webrequest|invoke-restmethod|downloadstring|net\.webclient)\b/i.test(cmd.rawSegment)
  ) {
    return {
      decision: "force_ask",
      ruleId: "G102",
      summaryKey: "G102",
      detail: "remote payload passed to PowerShell Invoke-Expression",
    };
  }
  if (
    SHELL_EXECUTABLES_SET.has(exe) &&
    /<\(\s*(curl|wget)\b/i.test(fullCommand)
  ) {
    return {
      decision: "force_ask",
      ruleId: "G102",
      summaryKey: "G102",
      detail: "remote script executed via process substitution",
    };
  }

  // G104: chmod -R 777 / a+rwx
  if (exe === "chmod") {
    const isRecursive = hasShortFlag(cmd.flags, "R") || hasAnyFlag(cmd.flags, ["--recursive"]);
    const isWorldWritable = cmd.args.some((a) => a === "777" || a === "0777" || a === "a+rwx");
    if (isWorldWritable && (isRecursive || cmd.positionals.some((p) => p.startsWith("/etc") || p.startsWith("/var") || p.startsWith("/usr")))) {
      return {
        decision: "force_ask",
        ruleId: "G104",
        summaryKey: "G104",
        detail: "permissive chmod 777 / a+rwx",
      };
    }
  }

  // G103: Sensitive credential/config paths referenced in command args
  const isPureTextCmd =
    TEXT_INSPECT_COMMANDS.has(exe) ||
    (exe === "git" && (cmd.positionals[0] === "commit" || cmd.positionals[0] === "log"));
  if (!isPureTextCmd) {
    for (const arg of cmd.args) {
      if (arg.startsWith("-") && !arg.startsWith("-d@")) continue;
      const normalizedArg = arg.startsWith("-d@") ? arg.slice(3) : arg;
      const sens = isSensitivePath(normalizedArg, ctx);
      if (sens.matched) {
        return {
          decision: "force_ask",
          ruleId: "G103",
          summaryKey: "G103",
          detail: `command accesses sensitive path (${sens.label ?? normalizedArg})`,
        };
      }
    }
  }

  return null;
}

const SHELL_EXECUTABLES_SET = new Set(["sh", "bash", "zsh", "dash", "ksh"]);

export function evaluateCommand(commandLine: string, ctx: PathContext): GuardMatch | null {
  const fork = checkForkBomb(commandLine);
  if (fork) return fork;

  const commands = parseShellCommands(commandLine);
  let bestForceAsk: GuardMatch | null = null;

  for (const cmd of commands) {
    const match = checkSingleCommand(cmd, commandLine, ctx);
    if (!match) continue;
    if (match.decision === "deny") return match;
    if (!bestForceAsk) bestForceAsk = match;
  }

  return bestForceAsk;
}

export function evaluateFileWrite(targetPaths: string[], ctx: PathContext): GuardMatch | null {
  for (const target of targetPaths) {
    if (!target.trim()) continue;
    const sens = isSensitivePath(target, ctx);
    if (sens.matched) {
      return {
        decision: "force_ask",
        ruleId: "G106",
        summaryKey: "G106",
        detail: `writing to sensitive file (${sens.label ?? target})`,
      };
    }
    if (!isInsideAllowedWriteRoots(target, ctx)) {
      return {
        decision: "force_ask",
        ruleId: "G106",
        summaryKey: "G106",
        detail: `writing outside workspace/artifact roots (${target})`,
      };
    }
  }
  return null;
}
