import { isSegmentAllowlisted, type GuardConfig } from "../config.js";
import {
  isGuardSelfTamperPath,
  isInsideAllowedWriteRoots,
  isRootOrCriticalSystemPath,
  isSensitivePath,
  type PathContext,
} from "./paths.js";
import { parseShellCommands, type ParsedCommand } from "./shell-parse.js";
import { commandContexts, extractDeleteCommandTargets, extractShellMutationTargets } from "./shell-targets.js";

export type GuardDecision = "deny" | "force_ask";

export interface GuardMatch {
  decision: GuardDecision;
  ruleId: string;
  summaryKey: string;
  detail: string;
}

const DOWNLOADERS = new Set([
  "curl",
  "wget",
  "iwr",
  "irm",
  "invoke-webrequest",
  "invoke-restmethod",
]);
const SHELL_SINKS = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "ksh",
  "pwsh",
  "powershell",
  "cmd",
  "python",
  "python3",
  "node",
  "iex",
  "invoke-expression",
]);

const PURE_TEXT_ECHO_COMMANDS = new Set(["echo", "write-output", "printf"]);
const SEARCH_COMMANDS = new Set(["grep", "rg", "select-string"]);
const GIT_GLOBAL_VALUE_FLAGS = new Set([
  "-C",
  "-c",
  "--git-dir",
  "--work-tree",
  "--namespace",
  "--config-env",
]);
const SHELL_EXECUTABLES_SET = new Set(["sh", "bash", "zsh", "dash", "ksh"]);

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
  if (exe === "rm") {
    return hasShortFlag(cmd.flags, "r") || hasAnyFlag(cmd.flags, ["--recursive"]);
  }
  if (exe === "remove-item" || exe === "ri") {
    return cmd.flags.some((f) => /^-r(ecurse)?(:(\$?true|1))?$/i.test(f) || f.toLowerCase() === "--recurse");
  }
  if (exe === "rd" || exe === "rmdir" || exe === "del" || exe === "erase") {
    return (
      hasAnyFlag(cmd.flags, ["/s", "-r", "-recurse", "--recurse"]) ||
      cmd.flags.some((f) => /^-r(ecurse)?(:(\$?true|1))?$/i.test(f))
    );
  }
  return false;
}

function extractDeleteTargets(cmd: ParsedCommand): string[] {
  return extractDeleteCommandTargets(cmd);
}

function checkSelfTamperCommand(cmd: ParsedCommand, ctx: PathContext): GuardMatch | null {
  const exe = cmd.executable;
  const posLower = cmd.positionals.map((p) => p.toLowerCase());

  if (exe === "agy" && posLower[0] === "plugin") {
    const action = posLower[1];
    const targetPlugin = posLower[2];
    if (
      (action === "disable" || action === "uninstall" || action === "remove") &&
      (targetPlugin === "safelatch" || targetPlugin === "agy-guard")
    ) {
      return {
        decision: "deny",
        ruleId: "G004",
        summaryKey: "G004",
        detail: `CLI command "${exe} plugin ${action} ${targetPlugin}" attempts to disable runtime protection`,
      };
    }
  }

  if ((exe === "safelatch" || exe === "agy-guard") && posLower[0] === "uninstall") {
    return {
      decision: "deny",
      ruleId: "G004",
      summaryKey: "G004",
      detail: `CLI command "${exe} uninstall" attempts to remove runtime protection`,
    };
  }

  if ((exe === "npx" || exe === "npm" || exe === "pnpx" || exe === "bunx") && posLower.includes("uninstall")) {
    const mentionsGuard = posLower.some(
      (p) => p === "safelatch" || p.startsWith("safelatch@") || p === "agy-guard" || p.startsWith("agy-guard@"),
    );
    if (mentionsGuard) {
      return {
        decision: "deny",
        ruleId: "G004",
        summaryKey: "G004",
        detail: `CLI command "${exe}" attempts to uninstall SafeLatch`,
      };
    }
  }

  if (exe === "node" && posLower.includes("uninstall")) {
    const mentionsInstaller = posLower.some(
      (p) => p.endsWith("install.mjs") || p.endsWith("cli.mjs"),
    );
    if (mentionsInstaller) {
      return {
        decision: "deny",
        ruleId: "G004",
        summaryKey: "G004",
        detail: "Node script command attempts to uninstall SafeLatch",
      };
    }
  }

  const mutations = extractShellMutationTargets(cmd, ctx);
  for (const target of [...mutations.deletes, ...mutations.writes, ...mutations.metaChanges]) {
    const tamper = isGuardSelfTamperPath(target, ctx);
    if (tamper.matched) {
      return {
        decision: "deny",
        ruleId: "G004",
        summaryKey: "G004",
        detail: `command mutates ${tamper.label ?? target} (${target})`,
      };
    }
  }

  return null;
}

function parseGitSubcommand(args: string[]): { subcommand: string; subArgs: string[]; subFlags: string[]; subPositionals: string[] } | null {
  let i = 0;
  while (i < args.length) {
    const arg = args[i]!;
    if (GIT_GLOBAL_VALUE_FLAGS.has(arg)) {
      i += 2;
      continue;
    }
    if (/^--(git-dir|work-tree|namespace|config-env)=/.test(arg) || arg.startsWith("-")) {
      i++;
      continue;
    }
    const subcommand = arg.toLowerCase();
    const subArgs = args.slice(i + 1);
    const subFlags: string[] = [];
    const subPositionals: string[] = [];
    for (const a of subArgs) {
      if (a.startsWith("-")) subFlags.push(a);
      else subPositionals.push(a);
    }
    return { subcommand, subArgs, subFlags, subPositionals };
  }
  return null;
}

function checkForkBomb(commandLine: string): GuardMatch | null {
  if (!commandLine.includes("()")) return null;
  if (/:\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;?\s*:/.test(commandLine)) {
    return {
      decision: "deny",
      ruleId: "G003",
      summaryKey: "G003",
      detail: "fork bomb pattern detected",
    };
  }
  if (/([A-Za-z_][A-Za-z0-9_]{0,31})\(\)\s*\{\s*\1\s*\|\s*\1\s*&\s*\}\s*;\s*\1/.test(commandLine)) {
    return {
      decision: "deny",
      ruleId: "G003",
      summaryKey: "G003",
      detail: "recursive fork bomb pattern detected",
    };
  }
  return null;
}

function extractArgCandidatePaths(arg: string): string[] {
  const candidates: string[] = [];
  const eqIdx = arg.indexOf("=");
  if (arg.startsWith("-") && eqIdx !== -1) {
    const val = arg.slice(eqIdx + 1).replace(/^@/, "");
    if (val) candidates.push(val);
    return candidates;
  }
  if (arg.startsWith("-d@")) {
    candidates.push(arg.slice(3));
    return candidates;
  }
  const atIdx = arg.indexOf("=@");
  if (atIdx !== -1) {
    candidates.push(arg.slice(atIdx + 2));
    return candidates;
  }
  if (!arg.startsWith("-")) {
    candidates.push(arg.replace(/^@/, ""));
  }
  return candidates;
}

function checkRedirectionTargets(cmd: ParsedCommand, ctx: PathContext): GuardMatch | null {
  for (const redir of cmd.redirections) {
    const sens = isSensitivePath(redir, ctx);
    if (sens.matched) {
      return {
        decision: "force_ask",
        ruleId: "G103",
        summaryKey: "G103",
        detail: `redirection targets sensitive path (${sens.label ?? redir})`,
      };
    }
    if (!isInsideAllowedWriteRoots(redir, ctx)) {
      return {
        decision: "force_ask",
        ruleId: "G106",
        summaryKey: "G106",
        detail: `redirection writes outside workspace/artifact roots (${redir})`,
      };
    }
  }
  return null;
}

function checkSingleCommand(cmd: ParsedCommand, fullCommand: string, ctx: PathContext): GuardMatch | null {
  const exe = cmd.executable;

  // G004: Targeted self-defense against tampering or disabling SafeLatch
  const selfTamper = checkSelfTamperCommand(cmd, ctx);
  if (selfTamper) return selfTamper;

  // Check shell redirections (> .env, > .agents/hooks.json, > /etc/hosts) on ALL commands
  const redirMatch = checkRedirectionTargets(cmd, ctx);
  if (redirMatch) return redirMatch;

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
  if (exe === "dd" && cmd.args.some((a) => /^of=(\/dev\/|\\\\\.\\physicaldrive)/i.test(a))) {
    return {
      decision: "deny",
      ruleId: "G002",
      summaryKey: "G002",
      detail: "dd writing directly to block device",
    };
  }

  // G101: Destructive git operations (handles global flags like `git -C dir reset --hard`)
  if (exe === "git") {
    const gitParsed = parseGitSubcommand(cmd.args);
    if (gitParsed) {
      const { subcommand: sub, subFlags, subPositionals } = gitParsed;
      if (sub === "reset" && hasAnyFlag(subFlags, ["--hard"])) {
        return {
          decision: "force_ask",
          ruleId: "G101",
          summaryKey: "G101",
          detail: "git reset --hard discards uncommitted changes",
        };
      }
      if (
        sub === "clean" &&
        (hasShortFlag(subFlags, "f") || hasAnyFlag(subFlags, ["--force"])) &&
        !hasShortFlag(subFlags, "n") &&
        !hasAnyFlag(subFlags, ["--dry-run"])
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
        (hasShortFlag(subFlags, "f") || hasAnyFlag(subFlags, ["--force"]) || subPositionals.some((p) => p.startsWith("+"))) &&
        !hasAnyFlag(subFlags, ["--force-with-lease"])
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
        subPositionals.some((p) => p === "." || p === "./" || p === "*")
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
        subFlags.includes("-D") &&
        subPositionals.some((p) => p === "main" || p === "master")
      ) {
        return {
          decision: "force_ask",
          ruleId: "G101",
          summaryKey: "G101",
          detail: "git branch -D on primary branch",
        };
      }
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
    /\b(downloadstring|net\.webclient)\b/i.test(cmd.rawSegment) &&
    cmd.pipedTo &&
    SHELL_SINKS.has(cmd.pipedTo)
  ) {
    return {
      decision: "force_ask",
      ruleId: "G102",
      summaryKey: "G102",
      detail: "remote WebClient download piped to PowerShell evaluator",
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
  if (SHELL_EXECUTABLES_SET.has(exe) && /<\(\s*(curl|wget)\b/i.test(fullCommand)) {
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
    if (
      isWorldWritable &&
      (isRecursive ||
        cmd.positionals.some((p) => p.startsWith("/etc") || p.startsWith("/var") || p.startsWith("/usr")))
    ) {
      return {
        decision: "force_ask",
        ruleId: "G104",
        summaryKey: "G104",
        detail: "permissive chmod 777 / a+rwx",
      };
    }
  }

  // G103: Sensitive credential/config paths referenced in command args
  const gitSub = exe === "git" ? parseGitSubcommand(cmd.args)?.subcommand : undefined;
  const isPathQuery = ["test-path", "test", "["].includes(exe) ||
    (gitSub !== undefined && ["check-ignore", "status", "ls-files"].includes(gitSub));
  const isEchoText = PURE_TEXT_ECHO_COMMANDS.has(exe) || gitSub === "commit" || gitSub === "log" || isPathQuery;

  if (!isEchoText) {
    let argsToInspect = cmd.args;
    if (SEARCH_COMMANDS.has(exe)) {
      // For grep/rg/select-string, skip the pattern positional (or -e/-Pattern value), still check file paths!
      const hasExplicitPatternFlag = hasAnyFlag(cmd.flags, ["-e", "--regexp", "-pattern"]);
      let skippedPattern = hasExplicitPatternFlag;
      argsToInspect = [];
      for (let i = 0; i < cmd.args.length; i++) {
        const a = cmd.args[i]!;
        if (a === "-e" || a === "--regexp" || a.toLowerCase() === "-pattern") {
          i++;
          continue;
        }
        if (!a.startsWith("-") && !skippedPattern) {
          skippedPattern = true;
          continue;
        }
        argsToInspect.push(a);
      }
    }

    for (const arg of argsToInspect) {
      for (const candidate of extractArgCandidatePaths(arg)) {
        const sens = isSensitivePath(candidate, ctx);
        if (sens.matched) {
          return {
            decision: "force_ask",
            ruleId: "G103",
            summaryKey: "G103",
            detail: `command accesses sensitive path (${sens.label ?? candidate})`,
          };
        }
      }
    }
  }

  return null;
}

export function evaluateCommand(
  commandLine: string,
  ctx: PathContext,
  config?: GuardConfig,
): GuardMatch | null {
  const fork = checkForkBomb(commandLine);
  if (fork) {
    if (!config || !isSegmentAllowlisted(commandLine, fork.ruleId, config)) {
      return fork;
    }
    return null;
  }

  const parseState = { depthExceeded: false };
  const commands = parseShellCommands(commandLine, 0, parseState);
  let bestForceAsk: GuardMatch | null = parseState.depthExceeded
    ? { decision: "force_ask", ruleId: "G107", summaryKey: "G107", detail: "nested commands require manual review" }
    : null;

  for (const { cmd, ctx: currentCtx } of commandContexts(commands, ctx)) {
    const match = checkSingleCommand(cmd, commandLine, currentCtx);
    if (!match) continue;
    if (config && isSegmentAllowlisted(cmd.rawSegment, match.ruleId, config)) {
      continue;
    }
    if (match.decision === "deny") return match;
    if (!bestForceAsk) bestForceAsk = match;
  }

  return bestForceAsk;
}

export function evaluateFileWrite(targetPaths: string[], ctx: PathContext): GuardMatch | null {
  let firstWarning: GuardMatch | null = null;
  for (const target of targetPaths) {
    if (!target.trim()) continue;
    const tamper = isGuardSelfTamperPath(target, ctx);
    if (tamper.matched) {
      return {
        decision: "deny",
        ruleId: "G004",
        summaryKey: "G004",
        detail: `writing to ${tamper.label ?? target} (${target})`,
      };
    }
    const sens = isSensitivePath(target, ctx);
    if (sens.matched) {
      firstWarning ??= {
        decision: "force_ask",
        ruleId: "G106",
        summaryKey: "G106",
        detail: `writing to sensitive file (${sens.label ?? target})`,
      };
      continue;
    }
    if (!isInsideAllowedWriteRoots(target, ctx)) {
      firstWarning ??= {
        decision: "force_ask",
        ruleId: "G106",
        summaryKey: "G106",
        detail: `writing outside workspace/artifact roots (${target})`,
      };
    }
  }
  return firstWarning;
}
