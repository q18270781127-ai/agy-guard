# Product Definition: agy-guard

## Title & Summary

**agy-guard — Local safety net for Google Antigravity**

`agy-guard` is a 100% local, zero-runtime-dependency plugin and CLI for Google Antigravity (2.0 / IDE / CLI). It intercepts destructive agent tool calls before execution, automatically snapshots workspace files before modifications or deletions for one-command rollback, and performs fully offline security audits of installed plugins, hooks, MCP configurations, rules, and skills.

## Target Users

- Google Antigravity users (Antigravity 2.0, IDE, and CLI) running autonomous or semi-autonomous coding sessions who want deterministic protection against accidental file deletion or destructive shell commands.
- Developers installing community plugins, skills, or MCP servers from GitHub who want a local-first, privacy-preserving security audit without uploading configurations to third-party cloud APIs.
- Both English-speaking and Chinese-speaking developer communities.

## Core Capabilities (v0.1.0 MVP)

1. **Guard (`PreToolUse` Deterministic Gate)**: Intercepts catastrophic commands (`deny`) and high-risk operations or out-of-workspace/sensitive-path writes (`force_ask`) via Antigravity's native lifecycle hooks.
2. **Snapshot & Restore**: Automatically captures lightweight, content-addressed file snapshots prior to destructive commands or file edits/writes, with strict size/retention caps and CLI-only `snapshots`, `diff`, and `restore` commands.
3. **Offline Security Audit**: Read-only static scanner covering Antigravity-specific surfaces (`plugin.json`, `hooks.json`, per-plugin and global `mcp_config.json`, `rules/*.md`, `skills/**/SKILL.md`, and referenced hook scripts) with A–F scoring and terminal/JSON/Markdown reports.

## Non-Goals

- **Not a sandbox**: Does not attempt OS-level containerization or syscall isolation.
- **Does not weaken native permissions**: Never overrides or bypasses Antigravity's built-in permission model.
- **Zero cloud / telemetry / LLM calls**: Never uploads source code, prompts, transcripts, or configs; performs deterministic local analysis only.
- **Non-invasive**: Never patches Antigravity binaries, host JS files, or other installed plugins.

## Success Metrics

- One-line cross-platform installation (`install.ps1` / `install.sh`).
- Hook internal execution latency (`handlePreToolUsePayload` p95 ≤ 25 ms, incremental Node startup overhead ≤ 80 ms); Windows OS cold-spawn wall-clock p95 ≤ 300 ms (POSIX ≤ 150 ms).
- Benign command corpus (≥ 200 common developer commands): **0 false positives**.
- Dangerous command corpus (≥ 80 destructive/exfiltration commands): **≥ 95% block/ask detection rate**.
