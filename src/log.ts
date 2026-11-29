import fs from "node:fs";
import path from "node:path";

const MAX_LOG_BYTES = 5 * 1024 * 1024;
const MAX_COMMAND_CHARS = 500;

export interface GuardLogEntry {
  t: string;
  event: string;
  toolName?: string;
  decision?: string;
  ruleId?: string;
  mode?: string;
  command?: string;
  snapshotId?: string;
  error?: string;
  ms?: number;
}

export function redactSecrets(input: string): string {
  return input
    .replace(/\bghp_[A-Za-z0-9]{10,}\b/g, "ghp_[REDACTED]")
    .replace(/\bgithub_pat_[A-Za-z0-9_]{10,}\b/g, "github_pat_[REDACTED]")
    .replace(/\bsk-[A-Za-z0-9_-]{10,}\b/g, "sk-[REDACTED]")
    .replace(/\bAKIA[0-9A-Z]{16}\b/g, "AKIA[REDACTED]")
    .replace(/\bAIza[0-9A-Za-z_-]{20,}\b/g, "AIza[REDACTED]")
    .replace(/\bnpm_[A-Za-z0-9]{16,}\b/g, "npm_[REDACTED]")
    .replace(/\bBearer\s+[A-Za-z0-9._-]{10,}\b/gi, "Bearer [REDACTED]")
    .replace(/:\/\/([^/\s:@]+):([^/\s@]+)@/g, "://$1:[REDACTED]@")
    .replace(
      /([A-Za-z0-9_]*(?:token|password|passwd|secret|api_?key|private_?key))\s*([:=])\s*("[^"]*"|'[^']*'|[^\s;|&'"]+)/gi,
      "$1$2[REDACTED]",
    );
}

export function sanitizeCommandForLog(command: string | undefined): string | undefined {
  if (!command) return undefined;
  const redacted = redactSecrets(command);
  return redacted.length > MAX_COMMAND_CHARS
    ? `${redacted.slice(0, MAX_COMMAND_CHARS)}...`
    : redacted;
}

export function appendLog(dataDir: string, entry: GuardLogEntry): void {
  try {
    const logDir = path.join(dataDir, "logs");
    fs.mkdirSync(logDir, { recursive: true });
    const logFile = path.join(logDir, "guard.jsonl");

    try {
      const stat = fs.statSync(logFile);
      if (stat.size >= MAX_LOG_BYTES) {
        const rotated = `${logFile}.1`;
        try {
          fs.renameSync(logFile, rotated);
        } catch {
          // Concurrent process may have already rotated or locked logFile
        }
      }
    } catch {
      // File does not exist yet
    }

    const sanitized: GuardLogEntry = {
      ...entry,
      command: sanitizeCommandForLog(entry.command),
      error: entry.error ? redactSecrets(entry.error).slice(0, MAX_COMMAND_CHARS) : undefined,
    };

    fs.appendFileSync(logFile, `${JSON.stringify(sanitized)}\n`, "utf8");
  } catch {
    // Logging must never break hook execution
  }
}
