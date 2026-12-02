import fs from "node:fs";
import path from "node:path";
import { expandPathTokens, inferPlatform, isInsideWorkspace, resolveTargetPath, type PathContext } from "./paths.js";
import type { ParsedCommand } from "./shell-parse.js";

const LOCATION_COMMANDS = new Set(["cd", "pushd", "set-location", "sl"]);

export function* commandContexts(commands: ParsedCommand[], ctx: PathContext) {
  const rootCtx = ctx.workspacePaths.length ? ctx : { ...ctx, workspacePaths: [ctx.cwd] };
  const contexts = new Map<ParsedCommand["scope"], PathContext>();
  for (const cmd of commands) {
    const current = contexts.get(cmd.scope) ??
      (cmd.scope.parent ? contexts.get(cmd.scope.parent) : undefined) ?? rootCtx;
    contexts.set(cmd.scope, current);
    yield { cmd, ctx: current };
    if (!LOCATION_COMMANDS.has(cmd.executable) || cmd.pipedFromPrev ||
        ["|", "|&", "&", "||"].includes(cmd.operatorAfter) || cmd.redirections.length) continue;

    const args = cmd.args.filter((arg) => !/^(?:-path|-literalpath|\/d|--)$/i.test(arg));
    if (args.length !== 1 || /^-|[*?]/.test(args[0]!)) continue;
    const cwd = resolveTargetPath(args[0]!, current);
    const nativePlatform = inferPlatform(current) === (process.platform === "win32" ? "win32" : "posix");
    if (cwd && (!nativePlatform || fs.statSync(cwd, { throwIfNoEntry: false })?.isDirectory())) {
      contexts.set(cmd.scope, { ...current, cwd });
    }
  }
}

function compileFileGlob(pattern: string, caseInsensitive: boolean): (name: string) => boolean {
  const flags = caseInsensitive ? "i" : "";
  const chunks = pattern.split("*").map((part) => Array.from(part, (ch) =>
    ch === "?" ? "[^]" : ch.replace(/[|\\{}()[\]^$+]/g, "\\$&")).join(""));
  const first = chunks.shift()!;
  if (chunks.length === 0) {
    const exact = new RegExp("^" + first + "$", flags);
    return (name) => exact.test(name);
  }
  const prefix = new RegExp("^" + first, flags);
  const suffix = new RegExp(chunks.pop()! + "$", flags);
  // Match fixed-width chunks in order, avoiding backtracking across multiple stars.
  const middle = chunks.filter(Boolean).map((chunk) => new RegExp(chunk, flags));
  return (name) => {
    const start = prefix.exec(name);
    const end = suffix.exec(name);
    if (!start || !end || start[0].length > end.index) return false;
    let remaining = name.slice(start[0].length, end.index);
    for (const matcher of middle) {
      const found = matcher.exec(remaining);
      if (!found) return false;
      remaining = remaining.slice(found.index + found[0].length);
    }
    return true;
  };
}

function appendSnapshotTargets(out: string[], raw: string, ctx: PathContext): void {
  const platform = inferPlatform(ctx);
  const api = platform === "win32" ? path.win32 : path.posix;
  const expanded = expandPathTokens(raw, ctx);
  if (!/[*?]/.test(expanded)) {
    if (isInsideWorkspace(raw, ctx)) out.push(resolveTargetPath(raw, ctx));
    return;
  }

  const parent = api.dirname(expanded);
  if (/[*?]/.test(parent) || platform !== (process.platform === "win32" ? "win32" : "posix")) return;
  const absParent = resolveTargetPath(parent, ctx);
  const pattern = api.basename(expanded);
  if (pattern.length > 255 || !isInsideWorkspace(api.join(absParent, ".safelatch-glob-probe"), ctx)) return;
  const matches = compileFileGlob(pattern, platform === "win32");
  try {
    for (const entry of fs.readdirSync(absParent, { withFileTypes: true })) {
      if (!entry.isFile() || !matches(entry.name)) continue;
      const candidate = api.join(absParent, entry.name);
      if (isInsideWorkspace(candidate, ctx)) out.push(candidate);
    }
  } catch {
    // An unreadable or missing directory has no safely enumerable file targets.
  }
}

export const DELETE_COMMANDS = new Set([
  "rm",
  "del",
  "erase",
  "rd",
  "rmdir",
  "remove-item",
  "ri",
  "unlink",
]);
export const MOVE_COMMANDS = new Set(["mv", "mi", "move", "move-item", "ren", "rni", "rename-item"]);
export const COPY_COMMANDS = new Set(["cp", "copy", "copy-item", "cpi"]);

const PS_WRITE_CMDS = new Set(["set-content", "add-content", "out-file"]);
const PS_SHORT_WRITE_ALIASES = new Set(["sc", "ac"]);
const PS_WRITE_FLAG_HINTS = new Set([
  "-path",
  "-literalpath",
  "-filepath",
  "-value",
  "-encoding",
  "-enc",
  "-force",
  "-nonewline",
  "-append",
  "-noclobber",
]);
const META_CHANGE_COMMANDS = new Set(["chmod", "chown", "attrib", "icacls", "truncate"]);

export interface ShellMutationTargets {
  deletes: string[];
  writes: string[];
  metaChanges: string[];
  snapshotCandidates: string[];
}

export function extractDeleteCommandTargets(cmd: ParsedCommand): string[] {
  const targets: string[] = [];
  for (let i = 0; i < cmd.args.length; i++) {
    const arg = cmd.args[i]!;
    const inlinePath = /^-(?:path|literalpath)[:=](.+)$/i.exec(arg);
    if (inlinePath?.[1]) {
      targets.push(inlinePath[1]);
      continue;
    }
    if (/^-(?:path|literalpath)$/i.test(arg) && i + 1 < cmd.args.length) {
      targets.push(cmd.args[++i]!);
      continue;
    }
    if (arg.startsWith("-")) continue;
    if (
      (cmd.executable === "rd" ||
        cmd.executable === "rmdir" ||
        cmd.executable === "del" ||
        cmd.executable === "erase") &&
      /^\/([a-zA-Z?]{1,4})$/.test(arg)
    ) {
      continue;
    }
    targets.push(arg);
  }
  return targets;
}

function isSedInPlace(cmd: ParsedCommand): boolean {
  return cmd.flags.some(
    (f) => /^--in-place(?:=.*)?$/i.test(f) || (/^-[a-zA-Z]*i/.test(f) && !f.startsWith("--")),
  );
}

function sedBackupSuffix(cmd: ParsedCommand): string | undefined {
  const skippableSuffix = cmd.args.indexOf("-i");
  const separate = skippableSuffix >= 0 ? cmd.args[skippableSuffix + 1] : undefined;
  if (separate && /^\.[\w.-]+$/.test(separate)) return separate;
  for (const flag of cmd.flags) {
    const match = /^(?:--in-place=|-[a-zA-Z]*i)(\.[\w.-]+)$/.exec(flag);
    if (match) return match[1];
  }
  return undefined;
}

function withBackupSuffix(targets: string[], suffix?: string): string[] {
  return suffix ? targets.flatMap((target) => [target, target + suffix]) : targets;
}

function extractSedInPlaceTargets(cmd: ParsedCommand): string[] {
  if (!isSedInPlace(cmd)) return [];
  const hasScriptFlag = cmd.args.some((arg) =>
    /^-(?:e|f)(?:.+)?$/.test(arg) || /^-[nEri]*[ef]$/.test(arg) || /^--(?:expression|file)(?:=.*)?$/.test(arg));
  const targets: string[] = [];
  let skippedScript = hasScriptFlag;

  for (let i = 0; i < cmd.args.length; i++) {
    const arg = cmd.args[i]!;
    if (arg === "-i" && (cmd.args[i + 1] === "" || /^\.[\w.-]+$/.test(cmd.args[i + 1] ?? ""))) {
      // macOS BSD `sed -i '' expr file`
      i++;
      continue;
    }
    if (/^-[nEri]*[ef]$/.test(arg) || arg === "--expression" || arg === "--file") {
      i++;
      continue;
    }
    if (arg.startsWith("-")) continue;
    if (!skippedScript) {
      skippedScript = true;
      continue;
    }
    if (arg.trim()) targets.push(arg);
  }
  return targets;
}

function isPerlInPlace(cmd: ParsedCommand): boolean {
  // Case-sensitive `-i`, `-i.bak`, `-pi`, `-ni`, `-pie` (NEVER `-Ilib` or `-Mstrict`)
  return cmd.flags.some((f) => /^-(?:i.*|[pnaelw0]+i(?:[pnaelw0]*|\.[\w.-]+))$/.test(f));
}

function extractPerlInPlaceTargets(cmd: ParsedCommand): string[] {
  if (!isPerlInPlace(cmd)) return [];
  const hasCodeFlag = cmd.args.some(
    (a) => a === "-e" || a === "-E" || /^-[pnlai]*[eE]$/.test(a),
  );
  const targets: string[] = [];
  let skippedProgram = hasCodeFlag;

  for (let i = 0; i < cmd.args.length; i++) {
    const arg = cmd.args[i]!;
    if (arg === "-e" || arg === "-E" || arg === "-I" || /^-[pnlai]*[eE]$/.test(arg)) {
      i++;
      continue;
    }
    if (arg.startsWith("-")) continue;
    if (!skippedProgram) {
      skippedProgram = true;
      continue;
    }
    if (arg.trim()) targets.push(arg);
  }
  return targets;
}

function extractPowerShellWriteTargets(cmd: ParsedCommand): string[] {
  const exe = cmd.executable;
  const isFullCmdlet = PS_WRITE_CMDS.has(exe);
  const isShortAlias =
    PS_SHORT_WRITE_ALIASES.has(exe) &&
    cmd.flags.some((f) => PS_WRITE_FLAG_HINTS.has(f.split(":")[0]!.split("=")[0]!.toLowerCase()));
  if (!isFullCmdlet && !isShortAlias) return [];

  const explicitPaths: string[] = [];
  const positionals: string[] = [];

  for (let i = 0; i < cmd.args.length; i++) {
    const arg = cmd.args[i]!;
    const inlinePath = /^-(?:path|literalpath|filepath)[:=](.+)$/i.exec(arg);
    if (inlinePath?.[1]) {
      explicitPaths.push(inlinePath[1]);
      continue;
    }
    if (/^-(?:path|literalpath|filepath)$/i.test(arg) && i + 1 < cmd.args.length) {
      explicitPaths.push(cmd.args[++i]!);
      continue;
    }
    if (/^-(?:value|encoding|enc)$/i.test(arg) && i + 1 < cmd.args.length) {
      i++;
      continue;
    }
    if (arg.startsWith("-")) continue;
    positionals.push(arg);
  }

  if (explicitPaths.length > 0) return explicitPaths;
  return positionals.length > 0 ? [positionals[0]!] : [];
}

function extractCopyTargets(cmd: ParsedCommand): { sources: string[]; dest?: string } {
  const sources: string[] = [];
  let dest: string | undefined;
  for (let i = 0; i < cmd.args.length; i++) {
    const arg = cmd.args[i]!;
    const named = /^(?:-(path|literalpath|destination)(?:[:=](.+))?|(-t|--target-directory)(?:=(.+))?)$/i.exec(arg);
    if (named) {
      const value = named[2] ?? named[4] ?? cmd.args[++i];
      if (!value) continue;
      if (named[3] || named[1]?.toLowerCase() === "destination") dest = value;
      else sources.push(value);
    } else if (cmd.executable === "install" && /^(?:-[mog]|--mode|--owner|--group|--suffix)$/.test(arg)) {
      i++;
    } else if (!arg.startsWith("-")) {
      sources.push(arg);
    }
  }
  return { sources, dest: dest ?? (sources.length >= 2 ? sources.pop() : undefined) };
}

function extractMoveTargets(cmd: ParsedCommand, ctx: PathContext): { rawAll: string[]; wsResolved: string[] } {
  const rawAll: string[] = [];
  const wsResolved: string[] = [];
  const rename = ["ren", "rni", "rename-item"].includes(cmd.executable);
  const platform = inferPlatform(ctx);
  const pathApi = platform === "win32" ? path.win32 : path.posix;

  let explicitPath: string | undefined;
  let explicitDest: string | undefined;
  const pos: string[] = [];

  for (let i = 0; i < cmd.args.length; i++) {
    const arg = cmd.args[i]!;
    const pInline = /^-(?:path|literalpath)[:=](.+)$/i.exec(arg);
    const dInline = /^-(?:destination|newname)[:=](.+)$/i.exec(arg);
    if (pInline?.[1]) {
      explicitPath = pInline[1];
      continue;
    }
    if (dInline?.[1]) {
      explicitDest = dInline[1];
      continue;
    }
    if (/^-(?:path|literalpath)$/i.test(arg) && i + 1 < cmd.args.length) {
      explicitPath = cmd.args[++i]!;
      continue;
    }
    if (/^-(?:destination|newname)$/i.test(arg) && i + 1 < cmd.args.length) {
      explicitDest = cmd.args[++i]!;
      continue;
    }
    if (!arg.startsWith("-")) {
      pos.push(arg);
    }
  }

  const sources = explicitPath ? [explicitPath] : pos.length >= 2 ? pos.slice(0, -1) : [];
  const destRaw = explicitDest ?? (pos.length >= 2 ? pos[pos.length - 1] : undefined);

  if (sources.length > 0 && destRaw) {
    const destAbs = rename && sources.length === 1 && !/[\\/]/.test(destRaw)
      ? pathApi.join(pathApi.dirname(resolveTargetPath(sources[0]!, ctx)), destRaw)
      : resolveTargetPath(destRaw, ctx);
    rawAll.push(...sources, rename ? destAbs : destRaw);
    const destIsDir = !rename && fs.statSync(destAbs, { throwIfNoEntry: false })?.isDirectory();
    for (const s of sources) {
      if (isInsideWorkspace(s, ctx)) {
        const srcAbs = resolveTargetPath(s, ctx);
        wsResolved.push(srcAbs);
        if (destIsDir && isInsideWorkspace(destRaw, ctx)) {
          appendSnapshotTargets(wsResolved, pathApi.join(destAbs, pathApi.basename(srcAbs)), ctx);
        }
      }
    }
    if (!destIsDir) appendSnapshotTargets(wsResolved, destAbs, ctx);
  } else {
    rawAll.push(...cmd.positionals);
  }
  return { rawAll, wsResolved };
}

function extractMetaChangeTargets(cmd: ParsedCommand): string[] {
  const exe = cmd.executable;
  if (!META_CHANGE_COMMANDS.has(exe)) return [];
  const targets: string[] = [];
  for (let i = 0; i < cmd.args.length; i++) {
    const arg = cmd.args[i]!;
    if (exe === "truncate" && (/^-(?:s|r)$/i.test(arg) || /^--(?:size|reference)$/i.test(arg))) {
      i++;
      continue;
    }
    if (arg.startsWith("-") || arg.startsWith("+")) continue;
    if (exe === "chmod" && (/^[0-7]{3,4}$/.test(arg) || /^[ugo]*[+-=][rwxXst]+$/.test(arg))) {
      continue;
    }
    if (exe === "chown" && targets.length === 0 && cmd.positionals.length >= 2) {
      // First positional of chown is owner[:group]
      continue;
    }
    targets.push(arg);
  }
  return targets;
}

export function extractShellMutationTargets(cmd: ParsedCommand, ctx: PathContext): ShellMutationTargets {
  const deletes: string[] = [];
  const writes: string[] = [...cmd.outputRedirections];
  const metaChanges: string[] = [];
  const snapshotCandidates: string[] = [];

  for (const r of cmd.outputRedirections) {
    appendSnapshotTargets(snapshotCandidates, r, ctx);
  }

  const exe = cmd.executable;

  if (DELETE_COMMANDS.has(exe)) {
    const delTargets = extractDeleteCommandTargets(cmd);
    deletes.push(...delTargets);
    for (const p of delTargets) {
      let cleaned = p;
      if (cleaned.endsWith("/*") || cleaned.endsWith("\\*")) {
        cleaned = cleaned.slice(0, -2) || ".";
      }
      if (cleaned === "." || cleaned === "./" || cleaned === ".\\") continue;
      appendSnapshotTargets(snapshotCandidates, cleaned, ctx);
    }
  } else if (MOVE_COMMANDS.has(exe)) {
    const mv = extractMoveTargets(cmd, ctx);
    writes.push(...mv.rawAll);
    snapshotCandidates.push(...mv.wsResolved);
  } else if (COPY_COMMANDS.has(exe) || (exe === "install" && !cmd.flags.some((flag) => flag === "-d" || flag === "--directory"))) {
    const { sources, dest } = extractCopyTargets(cmd);
    if (dest) {
      writes.push(dest);
      const destAbs = resolveTargetPath(dest, ctx);
      if (fs.statSync(destAbs, { throwIfNoEntry: false })?.isDirectory()) {
        const api = inferPlatform(ctx) === "win32" ? path.win32 : path.posix;
        for (const source of sources) {
          const matchedSources: string[] = [];
          if (/[*?]/.test(source)) appendSnapshotTargets(matchedSources, source, ctx);
          else matchedSources.push(resolveTargetPath(source, ctx));
          for (const file of matchedSources) {
            const child = api.join(destAbs, api.basename(file));
            writes.push(child);
            appendSnapshotTargets(snapshotCandidates, child, ctx);
          }
        }
      } else {
        appendSnapshotTargets(snapshotCandidates, dest, ctx);
      }
    }
  } else if (exe === "sed") {
    const sedTargets = withBackupSuffix(extractSedInPlaceTargets(cmd), sedBackupSuffix(cmd));
    writes.push(...sedTargets);
    for (const t of sedTargets) {
      appendSnapshotTargets(snapshotCandidates, t, ctx);
    }
  } else if (exe === "perl") {
    const backup = cmd.flags.map((flag) => /^-[pna]*i(\.[\w.-]+)$/.exec(flag)?.[1]).find(Boolean);
    const perlTargets = withBackupSuffix(extractPerlInPlaceTargets(cmd), backup);
    writes.push(...perlTargets);
    for (const t of perlTargets) {
      appendSnapshotTargets(snapshotCandidates, t, ctx);
    }
  } else if (exe === "tee") {
    for (const p of cmd.positionals) {
      if (!p.trim()) continue;
      writes.push(p);
      appendSnapshotTargets(snapshotCandidates, p, ctx);
    }
  } else if (PS_WRITE_CMDS.has(exe) || PS_SHORT_WRITE_ALIASES.has(exe)) {
    const psTargets = extractPowerShellWriteTargets(cmd);
    writes.push(...psTargets);
    for (const p of psTargets) {
      appendSnapshotTargets(snapshotCandidates, p, ctx);
    }
  } else if (exe === "git" && cmd.positionals.length >= 2) {
    const sub = cmd.positionals[0]!.toLowerCase();
    if (sub === "checkout" || sub === "restore") {
      for (const p of cmd.positionals.slice(1)) {
        if (p === "--") continue;
        if (p === "." || p === "./" || p === "*") {
          snapshotCandidates.push(path.resolve(ctx.cwd));
          continue;
        }
        if (isInsideWorkspace(p, ctx)) {
          const resolved = resolveTargetPath(p, ctx);
          if (fs.existsSync(resolved)) snapshotCandidates.push(resolved);
        }
      }
    }
  } else if (META_CHANGE_COMMANDS.has(exe)) {
    const targets = extractMetaChangeTargets(cmd);
    metaChanges.push(...targets);
    if (exe === "truncate") {
      for (const target of targets) appendSnapshotTargets(snapshotCandidates, target, ctx);
    }
  }

  return { deletes, writes, metaChanges, snapshotCandidates };
}
