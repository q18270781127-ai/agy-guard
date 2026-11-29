import path from "node:path";

export type GuardPlatform = "win32" | "posix";

export interface PathContext {
  cwd: string;
  workspacePaths: string[];
  homeDir: string;
  artifactDir?: string;
  platform?: GuardPlatform;
}

export interface SensitivePathResult {
  matched: boolean;
  label?: string;
}

const SAFE_ENV_SUFFIXES = new Set([
  ".env.example",
  ".env.sample",
  ".env.template",
  ".env.schema",
  ".env.dist",
  ".env.defaults",
]);

const POSIX_CRITICAL_ROOTS = new Set([
  "/",
  "/bin",
  "/boot",
  "/dev",
  "/etc",
  "/home",
  "/lib",
  "/lib64",
  "/opt",
  "/proc",
  "/root",
  "/sbin",
  "/sys",
  "/system",
  "/usr",
  "/users",
  "/var",
  "/library",
  "/applications",
]);

const WIN_CRITICAL_ROOTS = new Set([
  "windows",
  "program files",
  "program files (x86)",
  "programdata",
  "users",
  "system volume information",
]);

export function inferPlatform(ctx: PathContext): GuardPlatform {
  if (ctx.platform) return ctx.platform;
  if (/^[a-zA-Z]:[\\/]/.test(ctx.cwd) || /^[a-zA-Z]:[\\/]/.test(ctx.homeDir)) {
    return "win32";
  }
  return process.platform === "win32" ? "win32" : "posix";
}

function getPathApi(platform: GuardPlatform) {
  return platform === "win32" ? path.win32 : path.posix;
}

export function normalizeForCompare(p: string, platform: GuardPlatform): string {
  const api = getPathApi(platform);
  let resolved = api.normalize(p);
  if (resolved.length > 1 && (resolved.endsWith("/") || resolved.endsWith("\\"))) {
    if (!(platform === "win32" && /^[a-zA-Z]:\\$/.test(resolved))) {
      resolved = resolved.slice(0, -1);
    }
  }
  return platform === "win32" ? resolved.toLowerCase() : resolved;
}

export function expandPathTokens(raw: string, ctx: PathContext): string {
  const platform = inferPlatform(ctx);
  const api = getPathApi(platform);
  let s = raw.trim().replace(/^['"]|['"]$/g, "");
  if (!s) return s;

  s = s
    .replace(/\$\{HOME\}/gi, ctx.homeDir)
    .replace(/\$HOME\b/gi, ctx.homeDir)
    .replace(/\$env:USERPROFILE\b/gi, ctx.homeDir)
    .replace(/%USERPROFILE%/gi, ctx.homeDir)
    .replace(/\$env:HOME\b/gi, ctx.homeDir)
    .replace(/\$\{PWD\}/gi, ctx.cwd)
    .replace(/\$PWD\b/gi, ctx.cwd);

  if (s === "~" || s === "~/" || s === "~\\") {
    return ctx.homeDir;
  }
  if (s.startsWith("~/") || s.startsWith("~\\")) {
    return api.join(ctx.homeDir, s.slice(2));
  }
  return s;
}

export function resolveTargetPath(raw: string, ctx: PathContext): string {
  const platform = inferPlatform(ctx);
  const api = getPathApi(platform);
  let expanded = expandPathTokens(raw, ctx);
  if (!expanded) return "";
  if (expanded.endsWith("/*") || expanded.endsWith("\\*")) {
    expanded = expanded.slice(0, -1);
  }
  if (platform === "win32" && /^[a-zA-Z]:$/.test(expanded)) {
    return `${expanded}\\`;
  }
  if (platform === "win32" && expanded.startsWith("/") && !expanded.startsWith("//")) {
    const driveMatch = /^([a-zA-Z]:)/.exec(ctx.cwd);
    if (driveMatch) {
      return api.resolve(`${driveMatch[1]}${expanded}`);
    }
  }
  return api.isAbsolute(expanded) ? api.normalize(expanded) : api.resolve(ctx.cwd, expanded);
}

function isInsideRoot(targetResolved: string, rootResolved: string, platform: GuardPlatform): boolean {
  const api = getPathApi(platform);
  const normTarget = normalizeForCompare(targetResolved, platform);
  const normRoot = normalizeForCompare(rootResolved, platform);
  if (normTarget === normRoot) return true;
  const rel = api.relative(normRoot, normTarget);
  return rel !== "" && rel !== ".." && !rel.startsWith(`..${api.sep}`) && !api.isAbsolute(rel);
}

function isStrictDescendant(targetResolved: string, rootResolved: string, platform: GuardPlatform): boolean {
  const api = getPathApi(platform);
  const normTarget = normalizeForCompare(targetResolved, platform);
  const normRoot = normalizeForCompare(rootResolved, platform);
  if (normTarget === normRoot) return false;
  const rel = api.relative(normRoot, normTarget);
  return rel !== "" && rel !== ".." && !rel.startsWith(`..${api.sep}`) && !api.isAbsolute(rel);
}

export function getAllowedRoots(ctx: PathContext): string[] {
  const platform = inferPlatform(ctx);
  const baseRoots = ctx.workspacePaths.length > 0 ? ctx.workspacePaths : [ctx.cwd];
  const all = ctx.artifactDir ? [...baseRoots, ctx.artifactDir] : [...baseRoots];
  return all.map((r) => resolveTargetPath(r, { ...ctx, platform }));
}

export function isInsideAllowedWriteRoots(raw: string, ctx: PathContext): boolean {
  const platform = inferPlatform(ctx);
  const resolved = resolveTargetPath(raw, ctx);
  if (!resolved) return false;
  const roots = getAllowedRoots(ctx);
  return roots.some((root) => isStrictDescendant(resolved, root, platform));
}

export function isInsideWorkspace(raw: string, ctx: PathContext): boolean {
  const platform = inferPlatform(ctx);
  const resolved = resolveTargetPath(raw, ctx);
  if (!resolved) return false;
  const wsRoots = (ctx.workspacePaths.length > 0 ? ctx.workspacePaths : [ctx.cwd]).map((r) =>
    resolveTargetPath(r, { ...ctx, platform }),
  );
  return wsRoots.some((root) => isStrictDescendant(resolved, root, platform));
}

export function isRootOrCriticalSystemPath(raw: string, ctx: PathContext): boolean {
  const trimmed = raw.trim().replace(/^['"]|['"]$/g, "");
  if (!trimmed) return false;
  if (
    trimmed === "/" ||
    trimmed === "/*" ||
    trimmed === "\\*" ||
    trimmed === "~" ||
    trimmed === "~/" ||
    trimmed === "~/*" ||
    trimmed === "~\\" ||
    trimmed === "~\\*" ||
    trimmed === "." ||
    trimmed === "./" ||
    trimmed === ".\\" ||
    trimmed === "*" ||
    trimmed === ".." ||
    trimmed === "../" ||
    trimmed === "..\\"
  ) {
    return true;
  }

  const platform = inferPlatform(ctx);
  if (platform === "win32" && /^[a-zA-Z]:([\\/]\*?)?$/.test(trimmed)) {
    return true;
  }

  const resolved = resolveTargetPath(trimmed, ctx);
  const normResolved = normalizeForCompare(resolved, platform);
  const normHome = normalizeForCompare(resolveTargetPath(ctx.homeDir, ctx), platform);

  if (normResolved === normHome || normResolved === "/") {
    return true;
  }
  if (platform === "win32" && /^[a-z]:\\$/i.test(normResolved)) {
    return true;
  }

  const wsRoots = (ctx.workspacePaths.length > 0 ? ctx.workspacePaths : [ctx.cwd]).map((r) =>
    normalizeForCompare(resolveTargetPath(r, ctx), platform),
  );
  if (wsRoots.some((ws) => normResolved === ws)) {
    return true;
  }

  // If the target is outside all workspace roots (e.g. /etc, /usr/local, C:\Windows, ../..),
  // recursive deletion there is critical/catastrophic.
  const insideAnyWs = wsRoots.some((ws) => isInsideRoot(normResolved, ws, platform));
  if (!insideAnyWs) {
    if (platform === "posix") {
      const lower = normResolved.toLowerCase();
      if (POSIX_CRITICAL_ROOTS.has(lower)) return true;
      for (const root of POSIX_CRITICAL_ROOTS) {
        if (root !== "/" && lower.startsWith(`${root}/`)) return true;
      }
    } else {
      const m = /^[a-z]:\\([^\\]+)/i.exec(normResolved);
      if (m && WIN_CRITICAL_ROOTS.has(m[1].toLowerCase())) {
        return true;
      }
    }
    if (trimmed.startsWith("..") || normResolved.startsWith("/")) {
      return true;
    }
    if (platform === "win32" && /^[a-zA-Z]:[\\/]/.test(trimmed)) {
      return true;
    }
  }

  return false;
}

export function isSensitivePath(raw: string, ctx: PathContext): SensitivePathResult {
  const cleaned = raw.trim().replace(/^['"]|['"]$/g, "").replace(/^[<>@]+/, "");
  if (!cleaned) return { matched: false };

  const expanded = expandPathTokens(cleaned, ctx);
  const forward = expanded.replace(/\\/g, "/");
  const lower = forward.toLowerCase();
  const segments = lower.split("/").filter(Boolean);
  const base = segments[segments.length - 1] ?? "";

  if (!base) return { matched: false };

  // Public keys are non-secret
  if (base.endsWith(".pub")) {
    return { matched: false };
  }

  // Safe template/example env files
  if (SAFE_ENV_SUFFIXES.has(base)) {
    return { matched: false };
  }

  if (base === ".env" || (base.startsWith(".env.") && !SAFE_ENV_SUFFIXES.has(base))) {
    return { matched: true, label: ".env" };
  }

  if (segments.includes(".ssh")) {
    return { matched: true, label: "SSH config/key" };
  }
  if (segments.includes(".gnupg")) {
    return { matched: true, label: "GnuPG directory" };
  }
  const parentSeg = segments[segments.length - 2] ?? "";
  if (parentSeg === ".aws" && (base === "credentials" || base === "config")) {
    return { matched: true, label: "AWS credentials" };
  }
  if (parentSeg === ".kube" && base === "config") {
    return { matched: true, label: "Kubernetes config" };
  }
  if (base === ".npmrc" || base === ".pypirc" || base === ".netrc" || base === ".git-credentials") {
    return { matched: true, label: base };
  }
  if (/^id_(rsa|dsa|ecdsa|ed25519)$/.test(base) || /\.(pem|key|pfx|p12)$/i.test(base)) {
    return { matched: true, label: base };
  }
  if (
    lower.endsWith("/.agents/hooks.json") ||
    lower === ".agents/hooks.json" ||
    lower.endsWith("/.agents/agy-guard.json") ||
    lower === ".agents/agy-guard.json" ||
    lower.endsWith("/.gemini/config/hooks.json")
  ) {
    return { matched: true, label: "agent hook/guard config" };
  }

  return { matched: false };
}
