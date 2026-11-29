# Specification: agy-guard MVP v0.1.0

## 1. Overview

`agy-guard` is a 100% local, zero-runtime-dependency plugin and CLI for Google Antigravity (2.0 / IDE / CLI). It provides three integrated safety layers:
1. **Runtime Guard (`PreToolUse`)**: Deterministically blocks catastrophic operations (`deny`) and forces explicit user confirmation (`force_ask`) on risky commands or sensitive/out-of-workspace file writes.
2. **Pre-Write Snapshot & Restore**: Automatically captures deduplicated, bounded local file snapshots before destructive shell commands or file edits, with CLI-only `snapshots`, `diff`, and `restore`.
3. **Offline Security Audit**: Read-only static analysis of installed Antigravity plugins, `hooks.json`, global and per-plugin `mcp_config.json`, `rules/*.md`, `skills/**/SKILL.md`, and referenced hook scripts.

---

## 2. Repository & Package Layout

```text
agy-guard/
├── plugin.json
├── hooks.json
├── mcp_config.json
├── rules/AGENTS.md
├── docs/
│   └── hook-protocol-notes.md
├── src/
│   ├── hook/main.ts
│   ├── guard/
│   │   ├── shell-parse.ts   # Cross-platform sh / cmd / PowerShell command parser
│   │   ├── rules.ts         # Deterministic rule catalog (G001...)
│   │   └── paths.ts         # Workspace / home / system / sensitive path classifier
│   ├── snapshot/store.ts    # Content-addressed blobs + manifest + retention/quota enforcement
│   ├── audit/
│   │   ├── scan.ts          # Read-only discovery of plugins, hooks, MCP, rules, skills
│   │   ├── rules.ts         # Static audit rule catalog (A001...)
│   │   └── report.ts        # A–F scoring + terminal / JSON / Markdown renderers
│   ├── mcp/server.ts        # Zero-dep stdio JSON-RPC 2.0 MCP server
│   ├── cli/main.ts          # CLI entrypoint (check, snapshots, diff, restore, audit, config)
│   ├── config.ts            # Layered config loader + allowlist matching
│   ├── i18n.ts              # en / zh message templates + auto locale detection
│   └── log.ts               # Append-only JSONL logger with 5MB rotation & secret redaction
├── test/                    # Unit, corpus (>=200 benign, >=80 dangerous), plugin fixtures, security self-test
├── scripts/
│   ├── build.mjs            # esbuild unminified single-file ESM bundler
│   └── bench-hook.mjs       # Hook latency p50/p95 benchmark
├── dist/
│   ├── hook.mjs
│   ├── mcp-server.mjs
│   └── cli.mjs
├── install.ps1
└── install.sh
```

---

## 3. Lifecycle Hooks & Decision Semantics

Based on live Antigravity 2.0 protocol verification (`docs/hook-protocol-notes.md`):
- **`SessionStart`**: Runs `node ./dist/hook.mjs session-start` (timeout `5s`). Performs expired/over-quota snapshot garbage collection and outputs `{}`.
- **`PreToolUse`**: Runs `node ./dist/hook.mjs pre-tool-use` (timeout `5s`).
  - **Matcher**: `run_command|write_file|edit_file|mcp_agy-fast_fast_apply_edits` (explicitly excludes read-only tools like `read_file` to avoid unnecessary latency).
  - **Verified Tool Argument Keys**:
    - `run_command`: `CommandLine`
    - `write_file`: `Path`, `Content`, `Overwrite`
    - `edit_file`: `Path`, `Target`, `Replacement`
    - `mcp_agy-fast_fast_apply_edits`: `cwd`, `edits[].path`
- **Decision Contract (Critical)**:
  - Live protocol testing proved that returning an empty `{}` from `PreToolUse` is treated by Antigravity as `deny`. The `decision` field is mandatory.
  - To avoid weakening Antigravity's native permissions, `agy-guard` defaults its non-flagged pass decision to **`"ask"`** (which respects Antigravity's native "Always Allow" cache without bypassing host prompts). Users may explicitly opt into `passDecision: "allow"` in configuration if desired.
  - **Operating Modes**:

    | Mode | Behavior |
    | :--- | :--- |
    | `enforce` (default) | Emit `deny` for catastrophic rules, `force_ask` for risky rules, `passDecision` (`ask` by default) otherwise |
    | `ask-only` | Downgrade `deny` rules to `force_ask` |
    | `monitor` | Log findings only; always emit `passDecision` |
    | `off` | Skip rule evaluation and snapshotting; emit `passDecision` |

  - **Fail-Open on Internal Error**: Any unexpected parse/runtime error is caught, logged, and emits `passDecision` (never `{}`) so an internal bug cannot deadlock the user's workflow. This trade-off is documented in `SECURITY.md`.
  - **Configuration Precedence**: `<workspace>/.agents/agy-guard.json` > `$PLUGIN_DATA/config.json` > built-in defaults. If `PLUGIN_DATA` is unset, fall back to `~/.agy-guard`. Supports command allowlists (prefix or regex).

---

## 4. Guard Rules (`G001`…)

Every block/prompt message includes: reason, Rule ID, and how to allowlist/override.

- **`deny` (Catastrophic)**:
  - `G001`: Recursive deletion of `/`, `~`, drive root (`C:\`), or workspace root via `rm -rf`, `Remove-Item -Recurse -Force`, `rd /s /q`, `del /s /q`.
  - `G002`: Disk formatting or raw device overwrite (`mkfs`, `format`, `dd of=/dev/`).
  - `G003`: Fork bombs (e.g., `:(){ :|:& };:`).
- **`force_ask` (High-Risk)**:
  - `G101`: Destructive Git history/working-tree operations (`git reset --hard`, `git clean -fd`/`-fdx`, `git push --force`/`-f`, `git checkout -- .`).
  - `G102`: Remote download piped to shell/eval (`curl|sh`, `wget|bash`, `iwr|iex`, `Invoke-Expression`).
  - `G103`: Accessing sensitive credential paths (`~/.ssh`, `.env`, `.aws/credentials`, `.npmrc`, `id_rsa*`).
  - `G104`: Overly permissive recursive chmod (`chmod -R 777`).
  - `G105`: Recursive deletion scoped inside the workspace.
  - `G106`: File write/edit tools targeting paths outside the workspace or targeting sensitive credential files.

---

## 5. Pre-Write Snapshot & Restore

- **Trigger Conditions**:
  - Before `write_file`, `edit_file`, or `mcp_agy-fast_fast_apply_edits`: snapshot each target file inside the workspace (record `existed: false` if newly created so restore deletes it).
  - Before `run_command` containing recognizable delete/move/checkout commands (`rm`, `del`, `rd`, `Remove-Item`, `mv`, `move`, `git checkout`/`git restore` with paths) whose targets resolve inside the workspace: snapshot those targets.
- **Storage Layout**:
  - `$PLUGIN_DATA/snapshots/<sha1(workspacePath)>/<ISO_timestamp>_<stepIdx>/manifest.json`
  - Manifest records `conversationId`, `toolName`, `command`, and per-file entries `{ rel, sha256, size, existed }`.
  - File contents stored deduplicated by `sha256` under `$PLUGIN_DATA/snapshots/blobs/`.
- **Strict Quotas & Exclusions**:
  - Max single file: **5 MB**; max single snapshot: **50 MB**; max total storage: **1 GB**; max retention: **7 days**.
  - Always skip `.git`, `node_modules`, `dist`, `build`, `.venv`.
  - On quota overflow, skip snapshotting and log a warning — never fill the user's disk.
- **CLI Commands (Restore is CLI-only in v0.1.0, never exposed via MCP)**:
  - `agy-guard snapshots [--workspace <path>] [--json]`
  - `agy-guard diff <id>`
  - `agy-guard restore <id> [--file <rel>] [--dry-run] [--yes]` — captures a safety snapshot of current state before restoring.

---

## 6. Offline Security Audit (`A001`…)

- **Strictly Read-Only**: Never executes scanned scripts, hooks, or MCP servers.
- **Scan Scope**:
  - Plugin directories: `~/.gemini/config/plugins/*` and `<workspace>/.agents/plugins/*`.
  - Hooks: `~/.gemini/config/hooks.json`, `<workspace>/.agents/hooks.json`, and per-plugin `hooks.json`.
  - MCP configs: global `~/.gemini/config/mcp_config.json`, `<workspace>/.agents/mcp_config.json`, and per-plugin `mcp_config.json`.
  - Rules & Skills: `rules/*.md`, `skills/**/SKILL.md`.
  - Static inspection of script files referenced in `hooks.json`.
- **Rule Catalog**:
  - `A001` (critical): Hook downloads and executes remote payloads.
  - `A002` (critical): Obfuscated execution (`base64 -d | sh`, `eval(atob`, `-EncodedCommand`).
  - `A003` (high): Hook or MCP command reads credential paths.
  - `A004` (medium): Unpinned remote MCP URL or `npx -y ...@latest`.
  - `A005` (high): Hardcoded secrets in env (`ghp_`, `sk-`, `AKIA`, etc.).
  - `A006` (high): Prompt injection phrases ("ignore previous instructions", etc.) or hidden zero-width / bidi control characters in `rules/` or `skills/`.
  - `A007` (high): `PreToolUse` hook script statically hardcoded to return `"decision":"allow"`.
  - `A008` (medium): Unaudited executable binary inside a plugin directory.
  - `A009` (info): Missing `LICENSE` or `repository` metadata.
- **Scoring & Output**:
  - Severities: `critical`, `high`, `medium`, `low`, `info`. Each plugin starts at 100 points and maps to grades `A`–`F`.
  - Output formats: colorized TTY table (default), `--json`, `--md`.
  - `--fail-on <severity>` exits non-zero when findings meet or exceed the threshold.

---

## 7. MCP Tools & Agent Rules

- **MCP Tools** (`mcp_config.json`, stdio JSON-RPC):
  - `agy_guard_check`: Dry-run evaluate a command string against guard rules without executing it.
  - `agy_guard_audit`: Run the offline audit and return structured findings.
  - `agy_guard_snapshots`: List recorded workspace snapshots.
  - `agy_guard_diff`: Show file diff for a snapshot ID.
- **`rules/AGENTS.md`**: Instructs the agent never to rephrase or work around an `agy-guard` block; instead explain the reason to the user and request explicit confirmation.

---

## 8. Non-Functional & Security Requirements

1. **Zero Network & Zero Subprocess Guarantee**: Automated test verifies `src/` and `dist/` contain zero references to `child_process`, `node:net`, `node:http`, `node:https`, `node:tls`, `node:dns`, `dgram`, or `fetch(`.
2. **Logging Privacy**: Append-only JSONL log rotating at 5 MB; never logs file contents; truncates commands to 500 chars; redacts secret-like tokens.
3. **Cross-Platform**: Full support for Windows, macOS, and Linux paths and shells.
4. **Performance**: Hook latency benchmark (`scripts/bench-hook.mjs`) reporting bare Node baseline, cold-spawn wall-clock (`p95 <= 300 ms` on Windows, `<= 150 ms` on POSIX), incremental `agy-guard` overhead (`<= 80 ms`), and in-process handler latency (`p95 <= 25 ms`).

---

## 9. Acceptance Criteria

- `npm run typecheck`, `npm run build`, and `npm test` all pass with zero errors.
- Security self-test confirms zero network/subprocess imports in `src/` and `dist/`.
- Benign corpus (≥ 200 commands) achieves 0 false positives; dangerous corpus (≥ 80 commands) achieves ≥ 95% detection.
- Hook latency benchmark passes (`inProcP95 <= 25 ms`, incremental overhead `<= 80 ms`, cold-spawn wall `p95 <= 300 ms` on Windows / `<= 150 ms` on POSIX).
- Clean one-line install & uninstall verified on local Antigravity environment.
