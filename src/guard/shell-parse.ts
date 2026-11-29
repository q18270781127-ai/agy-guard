export interface ParsedCommand {
  executable: string;
  args: string[];
  flags: string[];
  positionals: string[];
  rawSegment: string;
  pipedTo?: string;
}

interface RawSegment {
  text: string;
  pipedFromPrev: boolean;
  operatorAfter: string;
}

const WRAPPER_EXECUTABLES = new Set(["sudo", "env", "command", "nohup", "time", "nice"]);
const SHELL_EXECUTABLES = new Set(["sh", "bash", "zsh", "dash", "ksh", "cmd", "cmd.exe", "powershell", "pwsh"]);

function splitIntoSegments(input: string): RawSegment[] {
  const segments: RawSegment[] = [];
  let current = "";
  let quote: "'" | '"' | null = null;
  let pipedFromPrev = false;

  const pushSegment = (op: string) => {
    const trimmed = current.trim();
    if (trimmed) {
      segments.push({ text: trimmed, pipedFromPrev, operatorAfter: op });
    }
    current = "";
    pipedFromPrev = op === "|";
  };

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    const next = input[i + 1] ?? "";

    if (quote === "'") {
      current += ch;
      if (ch === "'") quote = null;
      continue;
    }

    if (quote === '"') {
      current += ch;
      if (ch === "\\" && (next === '"' || next === "\\")) {
        current += next;
        i++;
        continue;
      }
      if (ch === '"') quote = null;
      continue;
    }

    if (ch === "'" || ch === '"') {
      quote = ch;
      current += ch;
      continue;
    }

    if (ch === "&" && next === "&") {
      pushSegment("&&");
      i++;
      continue;
    }
    if (ch === "|" && next === "|") {
      pushSegment("||");
      i++;
      continue;
    }
    if (ch === "|" || ch === ";" || ch === "\n") {
      pushSegment(ch);
      continue;
    }

    current += ch;
  }

  pushSegment("");
  return segments;
}

export function tokenizeSegment(segment: string): Array<{ value: string; quoted: boolean }> {
  const tokens: Array<{ value: string; quoted: boolean }> = [];
  let buf = "";
  let inToken = false;
  let wasQuoted = false;
  let quote: "'" | '"' | null = null;

  const flush = () => {
    if (inToken) {
      tokens.push({ value: buf, quoted: wasQuoted });
      buf = "";
      inToken = false;
      wasQuoted = false;
    }
  };

  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i]!;
    const next = segment[i + 1] ?? "";

    if (quote === "'") {
      if (ch === "'") {
        quote = null;
      } else {
        buf += ch;
      }
      continue;
    }

    if (quote === '"') {
      if (ch === "\\" && (next === '"' || next === "\\")) {
        buf += next;
        i++;
      } else if (ch === '"') {
        quote = null;
      } else {
        buf += ch;
      }
      continue;
    }

    if (ch === "'" || ch === '"') {
      quote = ch;
      inToken = true;
      wasQuoted = true;
      continue;
    }

    if (/\s/.test(ch)) {
      flush();
      continue;
    }

    inToken = true;
    buf += ch;
  }

  flush();
  return tokens;
}

function normalizeExecutableName(raw: string): string {
  const base = raw.replace(/\\/g, "/").split("/").pop() ?? raw;
  return base.toLowerCase();
}

function extractInlineSubcommand(exe: string, args: string[]): string | null {
  if (exe === "eval" && args.length > 0) {
    return args.join(" ");
  }
  if ((exe === "iex" || exe === "invoke-expression") && args.length > 0) {
    return args.join(" ");
  }
  if (!SHELL_EXECUTABLES.has(exe)) return null;

  for (let i = 0; i < args.length; i++) {
    const lower = args[i]!.toLowerCase();
    if (lower === "-c" || lower === "/c" || lower === "-command" || lower === "-enc" || lower === "-encodedcommand") {
      const rest = args.slice(i + 1).join(" ").trim();
      return rest || null;
    }
  }
  return null;
}

export function parseShellCommands(commandLine: string, depth = 0): ParsedCommand[] {
  if (depth > 3 || !commandLine.trim()) return [];
  const rawSegments = splitIntoSegments(commandLine);
  const parsed: ParsedCommand[] = [];

  for (let idx = 0; idx < rawSegments.length; idx++) {
    const seg = rawSegments[idx]!;
    const tokens = tokenizeSegment(seg.text);
    if (tokens.length === 0) continue;

    let pos = 0;
    // Strip PowerShell call operator '&' or leading env VAR=VAL assignments
    while (pos < tokens.length) {
      const val = tokens[pos]!.value;
      const quoted = tokens[pos]!.quoted;
      if (!quoted && val === "&") {
        pos++;
        continue;
      }
      if (!quoted && /^[A-Za-z_][A-Za-z0-9_]*=/.test(val)) {
        pos++;
        continue;
      }
      if (!quoted && WRAPPER_EXECUTABLES.has(normalizeExecutableName(val))) {
        pos++;
        // Skip wrapper flags like `nice -n 10` or `env -i`
        while (pos < tokens.length && tokens[pos]!.value.startsWith("-")) {
          pos++;
        }
        continue;
      }
      break;
    }

    if (pos >= tokens.length) continue;

    const rawExe = tokens[pos]!.value;
    const executable = normalizeExecutableName(rawExe);
    const args = tokens.slice(pos + 1).map((t) => t.value);
    const flags: string[] = [];
    const positionals: string[] = [];

    for (const a of args) {
      if (a.startsWith("-") || /^\/[a-zA-Z?]+$/.test(a)) {
        flags.push(a);
      } else {
        positionals.push(a);
      }
    }

    let pipedTo: string | undefined;
    if (seg.operatorAfter === "|" && idx + 1 < rawSegments.length) {
      const nextTokens = tokenizeSegment(rawSegments[idx + 1]!.text);
      if (nextTokens.length > 0) {
        pipedTo = normalizeExecutableName(nextTokens[0]!.value);
      }
    }

    parsed.push({
      executable,
      args,
      flags,
      positionals,
      rawSegment: seg.text,
      pipedTo,
    });

    // Unwrap nested shell subcommands (`bash -c "..."`, `powershell -Command "..."`, `cmd /c "..."`)
    const subCmd = extractInlineSubcommand(executable, args);
    if (subCmd) {
      parsed.push(...parseShellCommands(subCmd, depth + 1));
    }

    // Also unwrap PowerShell subexpression like `iex (irm https://...)`
    const parenMatch = /\(\s*([^()]+)\s*\)/.exec(seg.text);
    if ((executable === "iex" || executable === "invoke-expression") && parenMatch?.[1]) {
      parsed.push(...parseShellCommands(parenMatch[1], depth + 1));
    }

    // Also unwrap bash process substitution `<(curl ...)`
    const procSubMatch = /<\(\s*([^()]+)\s*\)/.exec(seg.text);
    if (procSubMatch?.[1]) {
      parsed.push(...parseShellCommands(procSubMatch[1], depth + 1));
    }
  }

  return parsed;
}
