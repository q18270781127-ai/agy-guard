import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type { GuardConfig } from "../config.js";
import { inferPlatform, isInsideWorkspace, normalizeForCompare, resolveTargetPath, type PathContext } from "../guard/paths.js";
import { parseShellCommands } from "../guard/shell-parse.js";
import { appendLog } from "../log.js";

const EXCLUDED_DIRS = new Set([".git", "node_modules", "dist", "build", ".venv", ".test-dist"]);

const DELETE_OR_MOVE_COMMANDS = new Set([
  "rm",
  "rm.exe",
  "del",
  "erase",
  "rd",
  "rmdir",
  "remove-item",
  "ri",
  "mv",
  "move",
  "move-item",
]);

export interface SnapshotFileEntry {
  rel: string;
  sha256?: string;
  size: number;
  existed: boolean;
}

export interface SnapshotManifest {
  id: string;
  createdAt: string;
  workspaceRoot: string;
  conversationId?: string;
  toolName: string;
  command?: string;
  files: SnapshotFileEntry[];
}

export interface SnapshotSummary extends SnapshotManifest {
  dirPath: string;
}

export interface CaptureSnapshotInput {
  toolName: string;
  commandLine?: string;
  fileTargets: string[];
  ctx: PathContext;
  config: GuardConfig;
  dataDir: string;
  conversationId?: string;
  stepIdx?: number;
}

export interface RestoreResult {
  snapshotId: string;
  preRestoreSnapshotId?: string;
  restored: string[];
  deleted: string[];
  skipped: string[];
  dryRun: boolean;
}

function getWorkspaceKey(workspaceRoot: string): string {
  const platform = /^[a-zA-Z]:[\\/]/.test(workspaceRoot) ? "win32" : inferPlatform({
    cwd: workspaceRoot,
    workspacePaths: [workspaceRoot],
    homeDir: workspaceRoot,
  });
  const norm = normalizeForCompare(workspaceRoot, platform);
  return crypto.createHash("sha1").update(norm).digest("hex").slice(0, 16);
}

function getSnapshotsRoot(dataDir: string): string {
  return path.join(dataDir, "snapshots");
}

function getBlobsRoot(dataDir: string): string {
  return path.join(getSnapshotsRoot(dataDir), "blobs");
}

function getBlobPath(dataDir: string, sha256: string): string {
  return path.join(getBlobsRoot(dataDir), sha256.slice(0, 2), sha256);
}

function toPosixRel(wsRoot: string, absPath: string): string {
  return path.relative(wsRoot, absPath).replace(/\\/g, "/");
}

function isSafeRelativeChild(wsRoot: string, rel: string): string | null {
  if (!rel || path.isAbsolute(rel)) return null;
  const resolved = path.resolve(wsRoot, rel);
  const back = path.relative(wsRoot, resolved);
  if (!back || back === ".." || back.startsWith(`..${path.sep}`) || path.isAbsolute(back)) {
    return null;
  }
  return resolved;
}

function extractCommandTargets(commandLine: string, ctx: PathContext): string[] {
  const cmds = parseShellCommands(commandLine);
  const targets: string[] = [];

  for (const cmd of cmds) {
    if (DELETE_OR_MOVE_COMMANDS.has(cmd.executable)) {
      const pos = cmd.positionals;
      // For mv/move/move-item, only snapshot source(s) (or destination too if it exists and would be overwritten!)
      for (const p of pos) {
        let cleaned = p;
        if (cleaned.endsWith("/*") || cleaned.endsWith("\\*")) {
          cleaned = cleaned.slice(0, -2) || ".";
        }
        if (cleaned === "." || cleaned === "./" || cleaned === ".\\") continue;
        if (isInsideWorkspace(cleaned, ctx)) {
          targets.push(resolveTargetPath(cleaned, ctx));
        }
      }
    } else if (cmd.executable === "git" && cmd.positionals.length >= 2) {
      const sub = cmd.positionals[0]!.toLowerCase();
      if (sub === "checkout" || sub === "restore") {
        for (const p of cmd.positionals.slice(1)) {
          if (p === "--" || p === ".") continue;
          if (isInsideWorkspace(p, ctx)) {
            const resolved = resolveTargetPath(p, ctx);
            if (fs.existsSync(resolved)) targets.push(resolved);
          }
        }
      }
    }
  }
  return targets;
}

function collectFilesFromTarget(
  absTarget: string,
  wsRoot: string,
  maxFileBytes: number,
  collected: Map<string, { absPath: string; existed: boolean; bytes?: Buffer; size: number }>,
  state: { totalBytes: number; maxSnapshotBytes: number; skippedReason?: string },
): void {
  if (state.skippedReason) return;

  let lstat: fs.Stats | null = null;
  try {
    lstat = fs.lstatSync(absTarget);
  } catch {
    const rel = toPosixRel(wsRoot, absTarget);
    if (rel && !rel.startsWith("..")) {
      collected.set(rel, { absPath: absTarget, existed: false, size: 0 });
    }
    return;
  }

  if (lstat.isSymbolicLink()) return;

  const baseName = path.basename(absTarget);
  if (lstat.isDirectory()) {
    if (EXCLUDED_DIRS.has(baseName)) return;
    let entries: fs.Dirent[] = [];
    try {
      entries = fs.readdirSync(absTarget, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      collectFilesFromTarget(
        path.join(absTarget, entry.name),
        wsRoot,
        maxFileBytes,
        collected,
        state,
      );
      if (state.skippedReason) return;
    }
    return;
  }

  if (!lstat.isFile()) return;
  const rel = toPosixRel(wsRoot, absTarget);
  if (!rel || rel.startsWith("..")) return;
  const parts = rel.split("/");
  if (parts.some((seg) => EXCLUDED_DIRS.has(seg))) return;

  if (lstat.size > maxFileBytes) {
    state.skippedReason = `file ${rel} exceeds maxFileBytes (${lstat.size} > ${maxFileBytes})`;
    return;
  }
  if (state.totalBytes + lstat.size > state.maxSnapshotBytes) {
    state.skippedReason = `snapshot exceeds maxSnapshotBytes (${state.maxSnapshotBytes})`;
    return;
  }

  const bytes = fs.readFileSync(absTarget);
  state.totalBytes += bytes.length;
  collected.set(rel, { absPath: absTarget, existed: true, bytes, size: bytes.length });
}

function getDirectorySizeBytes(dir: string): number {
  if (!fs.existsSync(dir)) return 0;
  let total = 0;
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      total += getDirectorySizeBytes(full);
    } else if (entry.isFile()) {
      total += fs.statSync(full).size;
    }
  }
  return total;
}

function makeSnapshotId(wsBucketDir: string, stepIdx?: number): string {
  const stamp = new Date().toISOString().replace(/[:.-]/g, "");
  const base = `${stamp}_${stepIdx ?? 0}`;
  let candidate = base;
  let n = 1;
  while (fs.existsSync(path.join(wsBucketDir, candidate))) {
    candidate = `${base}_${n++}`;
  }
  return candidate;
}

export function capturePreToolSnapshot(input: CaptureSnapshotInput): string | undefined {
  if (!input.config.snapshot.enabled) return undefined;
  const wsRoot = path.resolve(input.ctx.workspacePaths[0] ?? input.ctx.cwd);
  const rawTargets: string[] = [];

  if (input.toolName === "run_command" && input.commandLine) {
    rawTargets.push(...extractCommandTargets(input.commandLine, input.ctx));
  } else {
    for (const t of input.fileTargets) {
      if (isInsideWorkspace(t, input.ctx)) {
        rawTargets.push(resolveTargetPath(t, input.ctx));
      }
    }
  }

  if (rawTargets.length === 0) return undefined;

  const collected = new Map<string, { absPath: string; existed: boolean; bytes?: Buffer; size: number }>();
  const state: { totalBytes: number; maxSnapshotBytes: number; skippedReason?: string } = {
    totalBytes: 0,
    maxSnapshotBytes: input.config.snapshot.maxSnapshotBytes,
  };

  for (const target of rawTargets) {
    collectFilesFromTarget(
      target,
      wsRoot,
      input.config.snapshot.maxFileBytes,
      collected,
      state,
    );
    if (state.skippedReason) {
      appendLog(input.dataDir, {
        t: new Date().toISOString(),
        event: "SnapshotSkip",
        toolName: input.toolName,
        error: state.skippedReason,
      });
      return undefined;
    }
  }

  if (collected.size === 0) return undefined;

  const blobsRoot = getBlobsRoot(input.dataDir);
  let currentTotal = getDirectorySizeBytes(blobsRoot);
  if (currentTotal + state.totalBytes > input.config.snapshot.maxTotalBytes) {
    gcSnapshots(input.dataDir, input.config);
    currentTotal = getDirectorySizeBytes(blobsRoot);
    if (currentTotal + state.totalBytes > input.config.snapshot.maxTotalBytes) {
      appendLog(input.dataDir, {
        t: new Date().toISOString(),
        event: "SnapshotSkip",
        toolName: input.toolName,
        error: "snapshot storage exceeds maxTotalBytes",
      });
      return undefined;
    }
  }

  const wsKey = getWorkspaceKey(wsRoot);
  const wsBucketDir = path.join(getSnapshotsRoot(input.dataDir), wsKey);
  fs.mkdirSync(wsBucketDir, { recursive: true });

  const id = makeSnapshotId(wsBucketDir, input.stepIdx);
  const snapDir = path.join(wsBucketDir, id);
  fs.mkdirSync(snapDir, { recursive: true });

  const entries: SnapshotFileEntry[] = [];
  for (const [rel, item] of collected.entries()) {
    if (!item.existed || !item.bytes) {
      entries.push({ rel, size: 0, existed: false });
      continue;
    }
    const sha256 = crypto.createHash("sha256").update(item.bytes).digest("hex");
    const blobPath = getBlobPath(input.dataDir, sha256);
    fs.mkdirSync(path.dirname(blobPath), { recursive: true });
    if (!fs.existsSync(blobPath)) {
      fs.writeFileSync(blobPath, item.bytes);
    }
    entries.push({ rel, sha256, size: item.size, existed: true });
  }

  const manifest: SnapshotManifest = {
    id,
    createdAt: new Date().toISOString(),
    workspaceRoot: wsRoot,
    conversationId: input.conversationId,
    toolName: input.toolName,
    command: input.commandLine,
    files: entries,
  };
  fs.writeFileSync(path.join(snapDir, "manifest.json"), `${JSON.stringify(manifest, null, 2)}\n`, "utf8");
  return id;
}

export function listSnapshots(workspaceRoot: string, dataDir: string): SnapshotSummary[] {
  const wsKey = getWorkspaceKey(path.resolve(workspaceRoot));
  const wsBucketDir = path.join(getSnapshotsRoot(dataDir), wsKey);
  if (!fs.existsSync(wsBucketDir)) return [];

  const out: SnapshotSummary[] = [];
  for (const entry of fs.readdirSync(wsBucketDir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    const snapDir = path.join(wsBucketDir, entry.name);
    const manifestPath = path.join(snapDir, "manifest.json");
    if (!fs.existsSync(manifestPath)) continue;
    try {
      const parsed = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as SnapshotManifest;
      out.push({ ...parsed, dirPath: snapDir });
    } catch {
      // Skip corrupted manifest
    }
  }
  return out.sort((a, b) => b.createdAt.localeCompare(a.createdAt));
}

function findSnapshot(workspaceRoot: string, dataDir: string, snapshotId: string): SnapshotSummary {
  const all = listSnapshots(workspaceRoot, dataDir);
  const found = all.find((s) => s.id === snapshotId);
  if (!found) {
    throw new Error(`Snapshot "${snapshotId}" not found for workspace ${workspaceRoot}`);
  }
  return found;
}

function isProbablyBinary(buf: Buffer): boolean {
  const limit = Math.min(buf.length, 4096);
  for (let i = 0; i < limit; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

export function diffSnapshot(workspaceRoot: string, dataDir: string, snapshotId: string): string {
  const wsRoot = path.resolve(workspaceRoot);
  const snap = findSnapshot(wsRoot, dataDir, snapshotId);
  const sections: string[] = [];

  for (const entry of snap.files) {
    const absTarget = isSafeRelativeChild(wsRoot, entry.rel);
    if (!absTarget) continue;

    let beforeBuf: Buffer | null = null;
    if (entry.existed && entry.sha256) {
      const blobPath = getBlobPath(dataDir, entry.sha256);
      if (fs.existsSync(blobPath)) {
        beforeBuf = fs.readFileSync(blobPath);
      }
    }

    const afterExists = fs.existsSync(absTarget) && fs.statSync(absTarget).isFile();
    const afterBuf = afterExists ? fs.readFileSync(absTarget) : null;

    if (beforeBuf && afterBuf && beforeBuf.equals(afterBuf)) {
      continue;
    }
    if (!beforeBuf && !afterBuf) {
      continue;
    }

    sections.push(`--- snapshot/${entry.rel}`);
    sections.push(`+++ workspace/${entry.rel}`);

    if ((beforeBuf && isProbablyBinary(beforeBuf)) || (afterBuf && isProbablyBinary(afterBuf))) {
      sections.push(`Binary file differs (before=${beforeBuf?.length ?? 0}B, after=${afterBuf?.length ?? 0}B)`);
      continue;
    }

    const beforeLines = beforeBuf ? beforeBuf.toString("utf8").split(/\r?\n/) : [];
    const afterLines = afterBuf ? afterBuf.toString("utf8").split(/\r?\n/) : [];

    // Compact line diff highlighting changed lines
    const maxLen = Math.max(beforeLines.length, afterLines.length);
    for (let i = 0; i < maxLen; i++) {
      const b = beforeLines[i];
      const a = afterLines[i];
      if (b === a) {
        if (b !== undefined) sections.push(` ${b}`);
      } else {
        if (b !== undefined) sections.push(`-${b}`);
        if (a !== undefined) sections.push(`+${a}`);
      }
    }
  }

  return sections.length > 0 ? sections.join("\n") : "No differences between snapshot and current workspace.";
}

export function restoreSnapshot(
  workspaceRoot: string,
  dataDir: string,
  snapshotId: string,
  opts: { file?: string; dryRun?: boolean } = {},
): RestoreResult {
  const wsRoot = path.resolve(workspaceRoot);
  const snap = findSnapshot(wsRoot, dataDir, snapshotId);
  const selected = opts.file
    ? snap.files.filter((f) => f.rel === opts.file!.replace(/\\/g, "/"))
    : snap.files;

  const restored: string[] = [];
  const deleted: string[] = [];
  const skipped: string[] = [];

  if (selected.length === 0) {
    return { snapshotId, restored, deleted, skipped, dryRun: Boolean(opts.dryRun) };
  }

  let preRestoreSnapshotId: string | undefined;
  if (!opts.dryRun) {
    preRestoreSnapshotId = capturePreToolSnapshot({
      toolName: "agy-guard-restore",
      fileTargets: selected.map((f) => path.resolve(wsRoot, f.rel)),
      ctx: { cwd: wsRoot, workspacePaths: [wsRoot], homeDir: wsRoot },
      config: {
        mode: "enforce",
        passDecision: "ask",
        lang: "auto",
        allowCommands: [],
        allowRules: [],
        snapshot: {
          enabled: true,
          maxFileBytes: 50 * 1024 * 1024,
          maxSnapshotBytes: 200 * 1024 * 1024,
          maxTotalBytes: 2 * 1024 * 1024 * 1024,
          retentionDays: 7,
        },
      },
      dataDir,
      stepIdx: 0,
    });
  }

  for (const entry of selected) {
    const absTarget = isSafeRelativeChild(wsRoot, entry.rel);
    if (!absTarget) {
      skipped.push(entry.rel);
      continue;
    }

    if (!entry.existed) {
      if (fs.existsSync(absTarget)) {
        if (!opts.dryRun) {
          fs.rmSync(absTarget, { force: true });
        }
        deleted.push(entry.rel);
      } else {
        skipped.push(entry.rel);
      }
      continue;
    }

    if (!entry.sha256) {
      skipped.push(entry.rel);
      continue;
    }

    const blobPath = getBlobPath(dataDir, entry.sha256);
    if (!fs.existsSync(blobPath)) {
      skipped.push(entry.rel);
      continue;
    }

    if (!opts.dryRun) {
      fs.mkdirSync(path.dirname(absTarget), { recursive: true });
      fs.copyFileSync(blobPath, absTarget);
    }
    restored.push(entry.rel);
  }

  return {
    snapshotId,
    preRestoreSnapshotId,
    restored,
    deleted,
    skipped,
    dryRun: Boolean(opts.dryRun),
  };
}

export function gcSnapshots(
  dataDir: string,
  config: GuardConfig,
): { removedSnapshots: number; removedBlobs: number } {
  const snapsRoot = getSnapshotsRoot(dataDir);
  if (!fs.existsSync(snapsRoot)) return { removedSnapshots: 0, removedBlobs: 0 };

  const cutoffMs = Date.now() - config.snapshot.retentionDays * 24 * 60 * 60 * 1000;
  const allSnaps: Array<{ dirPath: string; createdMs: number; refs: Set<string> }> = [];
  let removedSnapshots = 0;

  for (const bucket of fs.readdirSync(snapsRoot, { withFileTypes: true })) {
    if (!bucket.isDirectory() || bucket.name === "blobs") continue;
    const bucketPath = path.join(snapsRoot, bucket.name);
    for (const snapEntry of fs.readdirSync(bucketPath, { withFileTypes: true })) {
      if (!snapEntry.isDirectory()) continue;
      const snapDir = path.join(bucketPath, snapEntry.name);
      const manifestPath = path.join(snapDir, "manifest.json");
      let createdMs = 0;
      const refs = new Set<string>();
      try {
        const m = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as SnapshotManifest;
        createdMs = Date.parse(m.createdAt) || 0;
        for (const f of m.files) {
          if (f.sha256) refs.add(f.sha256);
        }
      } catch {
        createdMs = 0;
      }
      if (createdMs < cutoffMs) {
        fs.rmSync(snapDir, { recursive: true, force: true });
        removedSnapshots++;
      } else {
        allSnaps.push({ dirPath: snapDir, createdMs, refs });
      }
    }
  }

  // Enforce maxTotalBytes by dropping oldest snapshots first
  const blobsRoot = getBlobsRoot(dataDir);
  if (getDirectorySizeBytes(blobsRoot) > config.snapshot.maxTotalBytes) {
    allSnaps.sort((a, b) => a.createdMs - b.createdMs);
    while (allSnaps.length > 0 && getDirectorySizeBytes(blobsRoot) > config.snapshot.maxTotalBytes) {
      const oldest = allSnaps.shift()!;
      fs.rmSync(oldest.dirPath, { recursive: true, force: true });
      removedSnapshots++;
    }
  }

  // Sweep unreferenced blobs
  const activeRefs = new Set<string>();
  for (const s of allSnaps) {
    for (const r of s.refs) activeRefs.add(r);
  }

  let removedBlobs = 0;
  if (fs.existsSync(blobsRoot)) {
    for (const shard of fs.readdirSync(blobsRoot, { withFileTypes: true })) {
      if (!shard.isDirectory()) continue;
      const shardDir = path.join(blobsRoot, shard.name);
      for (const blob of fs.readdirSync(shardDir, { withFileTypes: true })) {
        if (blob.isFile() && !activeRefs.has(blob.name)) {
          fs.rmSync(path.join(shardDir, blob.name), { force: true });
          removedBlobs++;
        }
      }
    }
  }

  return { removedSnapshots, removedBlobs };
}
