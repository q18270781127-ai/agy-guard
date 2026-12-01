import fs from "node:fs";
import path from "node:path";
import { inferPlatform, isInsideWorkspace, resolveTargetPath, type PathContext } from "./paths.js";
import type { ParsedCommand } from "./shell-parse.js";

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
export const MOVE_COMMANDS = new Set(["mv", "move", "move-item", "ren", "rename-item"]);
export const COPY_COMMANDS = new Set(["cp", "copy", "copy-item", "cpi"]);

const PS_WRITE_CMDS = new Set(["set-content", "add-content", "out-file"]);
const PS_SHORT_WRITE_ALIASES = new Set(["sc", "ac"]);
const PS_WRITE_FLAG_HINTS = new Set([
  "-path",
  "-literalpath",
  "-filepath",
  "-value",
  "-encoding",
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

function extractSedInPlaceTargets(cmd: ParsedCommand): string[] {
  if (!isSedInPlace(cmd)) return [];
  const hasScriptFlag = cmd.args.some(
    (a) =>
      /^-[a-zA-Z]*[ef]/.test(a) && !a.startsWith("--") ||
      /^--(?:expression|file)(?:=.*)?$/i.test(a),
  );
  const targets: string[] = [];
  let skippedScript = hasScriptFlag;

  for (let i = 0; i < cmd.args.length; i++) {
    const arg = cmd.args[i]!;
    if (arg === "-i" && cmd.args[i + 1] === "") {
      // macOS BSD `sed -i '' expr file`
      i++;
      continue;
    }
    if (arg === "-e" || arg === "-f" || arg === "--expression" || arg === "--file") {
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
  return cmd.flags.some((f) => /^-(?:i.*|[pnaelw0]+i[pnaelw0]*)$/.test(f));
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
    if (/^-(?:value|encoding)$/i.test(arg) && i + 1 < cmd.args.length) {
      i++;
      continue;
    }
    if (arg.startsWith("-")) continue;
    positionals.push(arg);
  }

  if (explicitPaths.length > 0) return explicitPaths;
  return positionals.length > 0 ? [positionals[0]!] : [];
}

function extractCopyDestinationTargets(cmd: ParsedCommand): string[] {
  for (let i = 0; i < cmd.args.length; i++) {
    const arg = cmd.args[i]!;
    const inlineDest = /^-destination[:=](.+)$/i.exec(arg);
    if (inlineDest?.[1]) return [inlineDest[1]];
    if (/^-destination$/i.test(arg) && i + 1 < cmd.args.length) {
      return [cmd.args[i + 1]!];
    }
  }
  if (cmd.positionals.length >= 2) {
    return [cmd.positionals[cmd.positionals.length - 1]!];
  }
  return [];
}

function extractMoveTargets(cmd: ParsedCommand, ctx: PathContext): { rawAll: string[]; wsResolved: string[] } {
  const rawAll: string[] = [];
  const wsResolved: string[] = [];
  const platform = inferPlatform(ctx);
  const pathApi = platform === "win32" ? path.win32 : path.posix;

  let explicitPath: string | undefined;
  let explicitDest: string | undefined;
  const pos: string[] = [];

  for (let i = 0; i < cmd.args.length; i++) {
    const arg = cmd.args[i]!;
    const pInline = /^-(?:path|literalpath)[:=](.+)$/i.exec(arg);
    const dInline = /^-destination[:=](.+)$/i.exec(arg);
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
    if (/^-destination$/i.test(arg) && i + 1 < cmd.args.length) {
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
    rawAll.push(...sources, destRaw);
    const destAbs = resolveTargetPath(destRaw, ctx);
    const destIsDir = fs.existsSync(destAbs) && fs.lstatSync(destAbs).isDirectory();
    for (const s of sources) {
      if (isInsideWorkspace(s, ctx)) {
        const srcAbs = resolveTargetPath(s, ctx);
        wsResolved.push(srcAbs);
        if (destIsDir && isInsideWorkspace(destRaw, ctx)) {
          wsResolved.push(pathApi.join(destAbs, pathApi.basename(srcAbs)));
        }
      }
    }
    if (!destIsDir && isInsideWorkspace(destRaw, ctx)) {
      wsResolved.push(destAbs);
    }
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
    if (isInsideWorkspace(r, ctx)) {
      snapshotCandidates.push(resolveTargetPath(r, ctx));
    }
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
      if (isInsideWorkspace(cleaned, ctx)) {
        snapshotCandidates.push(resolveTargetPath(cleaned, ctx));
      }
    }
  } else if (MOVE_COMMANDS.has(exe)) {
    const mv = extractMoveTargets(cmd, ctx);
    writes.push(...mv.rawAll);
    snapshotCandidates.push(...mv.wsResolved);
  } else if (COPY_COMMANDS.has(exe)) {
    const dests = extractCopyDestinationTargets(cmd);
    writes.push(...dests);
    for (const d of dests) {
      if (isInsideWorkspace(d, ctx)) {
        snapshotCandidates.push(resolveTargetPath(d, ctx));
      }
    }
  } else if (exe === "sed") {
    const sedTargets = extractSedInPlaceTargets(cmd);
    writes.push(...sedTargets);
    for (const t of sedTargets) {
      if (isInsideWorkspace(t, ctx)) {
        snapshotCandidates.push(resolveTargetPath(t, ctx));
      }
    }
  } else if (exe === "perl") {
    const perlTargets = extractPerlInPlaceTargets(cmd);
    writes.push(...perlTargets);
    for (const t of perlTargets) {
      if (isInsideWorkspace(t, ctx)) {
        snapshotCandidates.push(resolveTargetPath(t, ctx));
      }
    }
  } else if (exe === "tee") {
    for (const p of cmd.positionals) {
      if (!p.trim()) continue;
      writes.push(p);
      if (isInsideWorkspace(p, ctx)) {
        snapshotCandidates.push(resolveTargetPath(p, ctx));
      }
    }
  } else if (PS_WRITE_CMDS.has(exe) || PS_SHORT_WRITE_ALIASES.has(exe)) {
    const psTargets = extractPowerShellWriteTargets(cmd);
    writes.push(...psTargets);
    for (const p of psTargets) {
      if (isInsideWorkspace(p, ctx)) {
        snapshotCandidates.push(resolveTargetPath(p, ctx));
      }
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
    metaChanges.push(...extractMetaChangeTargets(cmd));
  }

  return { deletes, writes, metaChanges, snapshotCandidates };
}
