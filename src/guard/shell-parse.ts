interface CommandScope {
  parent?: CommandScope;
}

export interface ParsedCommand {
  scope: CommandScope;
  operatorAfter: string;
  pipedFromPrev: boolean;
  executable: string;
  args: string[];
  flags: string[];
  positionals: string[];
  redirections: string[];
  outputRedirections: string[];
  rawSegment: string;
  pipedTo?: string;
}

const OUTPUT_REDIR_OP_REGEX = /^(?:\d*>>?|\d*>\||&>>?|\*>>?)$/;
const ANY_REDIR_OP_REGEX = /^(?:\d*>>?|\d*>\||&>>?|\*>>?|\d*<<<?)$/;
const ATTACHED_REDIR_REGEX = /^(\d*>>?|\d*>\||&>>?|\*>>?|\d*<<<?)(.+)$/;

function isIgnorableOutputRedirTarget(target: string): boolean {
  const lower = target.trim().toLowerCase();
  return (
    !lower ||
    lower.startsWith("&") ||
    lower === "/dev/null" ||
    lower === "nul" ||
    lower === "$null" ||
    lower === "con"
  );
}

interface RawSegment {
  text: string;
  pipedFromPrev: boolean;
  operatorAfter: string;
}

const WRAPPER_EXECUTABLES = new Set(["sudo", "env", "command", "nohup", "time", "nice"]);
const SHELL_EXECUTABLES = new Set([
  "sh",
  "bash",
  "zsh",
  "dash",
  "ksh",
  "cmd",
  "powershell",
  "pwsh",
]);
const WIN_SLASH_FLAG_COMMANDS = new Set([
  "rd",
  "rmdir",
  "del",
  "erase",
  "format",
  "cmd",
  "dir",
  "robocopy",
  "xcopy",
  "taskkill",
]);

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
    pipedFromPrev = op === "|" || op === "|&";
  };

  for (let i = 0; i < input.length; i++) {
    const ch = input[i]!;
    const prev = i > 0 ? input[i - 1]! : "";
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
    if (ch === "|" && prev === ">") {
      current += ch;
      continue;
    }
    if (ch === "|" && next === "|") {
      pushSegment("||");
      i++;
      continue;
    }
    if (ch === "|" && next === "&") {
      pushSegment("|&");
      i++;
      continue;
    }
    // Split on background/cmd single '&' unless part of redirection >&, <&, &>
    if (ch === "&" && prev !== ">" && prev !== "<" && next !== ">") {
      pushSegment("&");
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

    if (ch === ">" || ch === "<" || ((ch === "&" || ch === "*") && next === ">")) {
      const operator = /^(?:[&*]>>?|>>|>\||<{1,3}|>)/.exec(segment.slice(i))?.[0];
      if (operator) {
        const fd = !wasQuoted && /^\d+$/.test(buf) && (ch === ">" || ch === "<") ? buf : "";
        if (fd) {
          buf = "";
          inToken = false;
        }
        flush();
        tokens.push({ value: fd + operator, quoted: false });
        i += operator.length - 1;
        continue;
      }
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
  const cleaned = raw.replace(/^\\+/, "");
  const base = cleaned.replace(/\\/g, "/").split("/").pop() ?? cleaned;
  return base.toLowerCase().replace(/\.(exe|cmd|bat|com)$/i, "");
}

function decodeBase64Utf16Le(b64: string): string | null {
  const cleaned = b64.trim();
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(cleaned) || cleaned.length < 8) return null;
  try {
    const buf = Buffer.from(cleaned, "base64");
    const utf16 = buf.toString("utf16le").replace(/\0/g, "").trim();
    if (utf16 && /[\x20-\x7e]/.test(utf16)) return utf16;
    const utf8 = buf.toString("utf8").trim();
    return utf8 || null;
  } catch {
    return null;
  }
}

function extractInlineSubcommand(exe: string, args: string[]): string | null {
  if ((exe === "eval" || exe === "iex" || exe === "invoke-expression") && args.length > 0) {
    return args.join(" ");
  }
  if (!SHELL_EXECUTABLES.has(exe)) return null;

  const isPosixShell = exe === "sh" || exe === "bash" || exe === "zsh" || exe === "dash" || exe === "ksh";
  const isPwsh = exe === "powershell" || exe === "pwsh";

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    const lower = arg.toLowerCase();

    if (isPosixShell && /^-[a-z]*c$/i.test(lower)) {
      const rest = args.slice(i + 1).join(" ").trim();
      return rest || null;
    }
    if (exe === "cmd" && lower === "/c") {
      const rest = args.slice(i + 1).join(" ").trim();
      return rest || null;
    }
    if (isPwsh) {
      if (lower === "-c" || lower === "-cmd" || lower === "-command") {
        const rest = args.slice(i + 1).join(" ").trim();
        return rest || null;
      }
      if (lower === "-e" || lower === "-ec" || lower === "-enc" || lower === "-encodedcommand") {
        const payload = args[i + 1];
        if (payload) {
          return decodeBase64Utf16Le(payload) ?? payload;
        }
      }
    }
  }
  return null;
}

function extractCommandSubstitutions(segment: string): string[] {
  const out: string[] = [];
  let quote: "'" | '"' | null = null;

  for (let i = 0; i < segment.length; i++) {
    const ch = segment[i]!;
    const next = segment[i + 1] ?? "";

    if (quote === "'") {
      if (ch === "'") quote = null;
      continue;
    }
    if (quote === '"') {
      if (ch === "\\" && (next === '"' || next === "\\")) {
        i++;
        continue;
      }
      if (ch === '"') {
        quote = null;
        continue;
      }
    } else if (ch === "'" || ch === '"') {
      quote = ch;
      continue;
    }

    // $(...) or <(...)
    if ((ch === "$" || ch === "<") && next === "(") {
      let depth = 1;
      let inner = "";
      let j = i + 2;
      while (j < segment.length && depth > 0) {
        const c = segment[j]!;
        if (c === "(") depth++;
        else if (c === ")") depth--;
        if (depth > 0) inner += c;
        j++;
      }
      if (inner.trim()) out.push(inner.trim());
      i = j - 1;
      continue;
    }

    // Backtick command substitution `...`
    if (ch === "`") {
      let inner = "";
      let j = i + 1;
      while (j < segment.length && segment[j] !== "`") {
        inner += segment[j]!;
        j++;
      }
      if (j < segment.length && inner.trim()) {
        out.push(inner.trim());
        i = j;
      }
    }
  }

  return out;
}

function stripOuterGrouping(tokens: Array<{ value: string; quoted: boolean }>): Array<{ value: string; quoted: boolean }> {
  const out = [...tokens];
  while (out.length > 0 && !out[0]!.quoted && (out[0]!.value === "(" || out[0]!.value === "{" || out[0]!.value === "&")) {
    out.shift();
  }
  if (out.length > 0 && !out[0]!.quoted && out[0]!.value.startsWith("(") && out[0]!.value.length > 1) {
    out[0] = { value: out[0]!.value.slice(1), quoted: false };
  }
  while (out.length > 0 && !out[out.length - 1]!.quoted && (out[out.length - 1]!.value === ")" || out[out.length - 1]!.value === "}")) {
    out.pop();
  }
  if (out.length > 0 && !out[out.length - 1]!.quoted && out[out.length - 1]!.value.endsWith(")") && !out[out.length - 1]!.value.includes("(")) {
    const trimmed = out[out.length - 1]!.value.slice(0, -1);
    if (trimmed) out[out.length - 1] = { value: trimmed, quoted: false };
    else out.pop();
  }
  return out;
}

function unwrapSegmentExecutable(segmentText: string): string | undefined {
  let tokens = stripOuterGrouping(tokenizeSegment(segmentText));
  let pos = 0;
  while (pos < tokens.length) {
    const val = tokens[pos]!.value;
    const quoted = tokens[pos]!.quoted;
    if (!quoted && (val === "&" || /^[A-Za-z_][A-Za-z0-9_]*=/.test(val))) {
      pos++;
      continue;
    }
    if (!quoted && WRAPPER_EXECUTABLES.has(normalizeExecutableName(val))) {
      pos++;
      while (pos < tokens.length && tokens[pos]!.value.startsWith("-")) {
        pos++;
      }
      continue;
    }
    break;
  }
  if (pos >= tokens.length) return undefined;
  return normalizeExecutableName(tokens[pos]!.value);
}

function isWindowsSwitchForExecutable(executable: string, arg: string): boolean {
  if (!WIN_SLASH_FLAG_COMMANDS.has(executable)) return false;
  return /^\/([a-zA-Z?]{1,4}|fs:[a-zA-Z0-9]+)$/i.test(arg);
}

export function parseShellCommands(
  commandLine: string,
  depth = 0,
  state = { depthExceeded: false },
  parent?: CommandScope,
): ParsedCommand[] {
  if (!commandLine.trim()) return [];
  if (depth > 4) {
    state.depthExceeded = true;
    return [];
  }
  const scope: CommandScope = { parent };
  const rawSegments = splitIntoSegments(commandLine);
  const parsed: ParsedCommand[] = [];

  for (let idx = 0; idx < rawSegments.length; idx++) {
    const seg = rawSegments[idx]!;
    const tokens = stripOuterGrouping(tokenizeSegment(seg.text));
    if (tokens.length === 0) continue;

    let pos = 0;
    while (pos < tokens.length) {
      const val = tokens[pos]!.value;
      const quoted = tokens[pos]!.quoted;
      if (!quoted && (val === "&" || val === "(" || val === "{")) {
        pos++;
        continue;
      }
      if (!quoted && /^[A-Za-z_][A-Za-z0-9_]*=/.test(val)) {
        pos++;
        continue;
      }
      if (!quoted && WRAPPER_EXECUTABLES.has(normalizeExecutableName(val))) {
        pos++;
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
    const rawArgs = tokens.slice(pos + 1);
    const args: string[] = [];
    const flags: string[] = [];
    const positionals: string[] = [];
    const redirections: string[] = [];
    const outputRedirections: string[] = [];

    for (let aIdx = 0; aIdx < rawArgs.length; aIdx++) {
      const tok = rawArgs[aIdx]!;
      const val = tok.value;

      if (!tok.quoted && ANY_REDIR_OP_REGEX.test(val)) {
        const nextTok = rawArgs[aIdx + 1];
        if (nextTok) {
          if (!isIgnorableOutputRedirTarget(nextTok.value)) {
            redirections.push(nextTok.value);
            if (OUTPUT_REDIR_OP_REGEX.test(val)) {
              outputRedirections.push(nextTok.value);
            }
          }
          aIdx++;
        }
        continue;
      }
      const attachedRedir = ATTACHED_REDIR_REGEX.exec(val);
      if (!tok.quoted && attachedRedir?.[1] && attachedRedir[2] && !isIgnorableOutputRedirTarget(attachedRedir[2])) {
        redirections.push(attachedRedir[2]);
        if (OUTPUT_REDIR_OP_REGEX.test(attachedRedir[1])) {
          outputRedirections.push(attachedRedir[2]);
        }
        continue;
      }

      args.push(val);
      if (val.startsWith("-") || isWindowsSwitchForExecutable(executable, val)) {
        flags.push(val);
      } else {
        positionals.push(val);
      }
    }

    let pipedTo: string | undefined;
    if ((seg.operatorAfter === "|" || seg.operatorAfter === "|&") && idx + 1 < rawSegments.length) {
      pipedTo = unwrapSegmentExecutable(rawSegments[idx + 1]!.text);
    }

    parsed.push({
      scope,
      operatorAfter: seg.operatorAfter,
      pipedFromPrev: seg.pipedFromPrev,
      executable,
      args,
      flags,
      positionals,
      redirections,
      outputRedirections,
      rawSegment: seg.text,
      pipedTo,
    });

    const subCmd = extractInlineSubcommand(executable, args);
    if (subCmd) {
      parsed.push(...parseShellCommands(subCmd, depth + 1, state, scope));
    }

    if (executable === "iex" || executable === "invoke-expression") {
      const parenMatch = /\(\s*([^()]+)\s*\)/.exec(seg.text);
      if (parenMatch?.[1]) {
        parsed.push(...parseShellCommands(parenMatch[1], depth + 1, state, scope));
      }
    }

    for (const subst of extractCommandSubstitutions(seg.text)) {
      parsed.push(...parseShellCommands(subst, depth + 1, state, scope));
    }
  }

  return parsed;
}
