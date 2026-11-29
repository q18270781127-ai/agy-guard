# Implementation Plan: agy-guard MVP v0.1.0

Follows TDD workflow (`conductor/workflow.md`): write failing tests first, implement minimal passing code, refactor, and verify at every phase checkpoint.

---

## Phase 1: Project Scaffolding, Build Pipeline, CI Skeleton & Security Self-Test

- [x] Task: Initialize TypeScript + Node 20 ESM project configuration
  - [x] Create `package.json` (zero runtime dependencies; `devDependencies`: `typescript`, `esbuild`, `@types/node`; scripts: `build`, `typecheck`, `test`, `bench`)
  - [x] Create `tsconfig.json` (`strict: true`, `target: ES2022`, `module: NodeNext`)
  - [x] Create `scripts/build.mjs` to bundle `dist/hook.mjs`, `dist/mcp-server.mjs`, `dist/cli.mjs` (unminified ESM) and compile tests to `.test-dist/`
- [x] Task: Add security self-test (no network / no subprocess)
  - [x] Write `test/security-self-check.test.ts` verifying `src/` and `dist/` contain no `child_process`, `node:net`, `node:http`, `node:https`, `node:tls`, `node:dns`, `dgram`, or `fetch(`
  - [x] Create minimal placeholder entrypoints so `build` and `test` execute end-to-end
- [x] Task: Create GitHub Actions CI skeleton (`.github/workflows/ci.yml`) across Ubuntu/macOS/Windows × Node 20/22
- [x] Task: Phase Verification & Checkpoint (Refer to workflow.md)

---

## Phase 2: Shell Command Parser, Path Classifier & Guard Rule Engine

- [ ] Task: Implement cross-platform path classifier (`src/guard/paths.ts`)
  - [ ] Write unit tests for workspace containment, home/root/drive-root detection, and sensitive credential paths (`~/.ssh`, `.env`, `.aws/credentials`, `.npmrc`, `id_rsa*`) across Windows and POSIX
  - [ ] Implement `src/guard/paths.ts`
- [ ] Task: Implement shell command parser (`src/guard/shell-parse.ts`)
  - [ ] Write unit tests covering `sh`/`bash`, `cmd`, and PowerShell command chains (`&&`, `||`, `;`, `|`), quoting, flags, and target extraction
  - [ ] Implement `src/guard/shell-parse.ts`
- [ ] Task: Implement Guard rule engine (`src/guard/rules.ts`)
  - [ ] Write unit tests for rules `G001`–`G003` (`deny`) and `G101`–`G106` (`force_ask`)
  - [ ] Build benign command corpus (`test/fixtures/benign-commands.json`, ≥ 200 commands) and verify 0 false positives
  - [ ] Build dangerous command corpus (`test/fixtures/dangerous-commands.json`, ≥ 80 commands) and verify ≥ 95% detection
  - [ ] Implement `src/guard/rules.ts`
- [ ] Task: Phase Verification & Checkpoint (Refer to workflow.md)

---

## Phase 3: Hook Entrypoint, Config, Modes, i18n & Latency Benchmark

- [ ] Task: Implement layered configuration & allowlist (`src/config.ts`)
  - [ ] Write unit tests for precedence (`.agents/agy-guard.json` > `$PLUGIN_DATA/config.json` > defaults), `PLUGIN_DATA` fallback (`~/.agy-guard`), modes (`enforce`/`ask-only`/`monitor`/`off`), `passDecision` (`ask`/`allow`), and prefix/regex allowlists
  - [ ] Implement `src/config.ts`
- [ ] Task: Implement bilingual i18n (`src/i18n.ts`) and privacy-safe JSONL logger (`src/log.ts`)
  - [ ] Write unit tests for `en`/`zh`/`auto` locale resolution, block message format (reason + rule ID + override hint), 5 MB log rotation, 500-char command truncation, and secret redaction
  - [ ] Implement `src/i18n.ts` and `src/log.ts`
- [ ] Task: Implement Hook entrypoint (`src/hook/main.ts`)
  - [ ] Write integration tests for `session-start` and `pre-tool-use` stdin/stdout JSON contracts (including `run_command`, `write_file`, `edit_file`, `mcp_agy-fast_fast_apply_edits`, and fail-open on malformed input)
  - [ ] Implement `src/hook/main.ts`
- [ ] Task: Add hook latency benchmark (`scripts/bench-hook.mjs`) and verify Windows p95 ≤ 150 ms
- [ ] Task: Phase Verification & Checkpoint (Refer to workflow.md)

---

## Phase 4: Content-Addressed Snapshot Store & Restore CLI

- [ ] Task: Implement snapshot store (`src/snapshot/store.ts`)
  - [ ] Write unit tests for `sha256` blob deduplication, `manifest.json` metadata, `existed: false` tracking, quota limits (5 MB file / 50 MB snapshot / 1 GB total / 7-day retention), excluded dirs (`.git`, `node_modules`, `dist`, `build`, `.venv`), and safe skip on quota overflow
  - [ ] Implement `src/snapshot/store.ts` and wire pre-write / pre-delete snapshotting into `src/hook/main.ts` and `session-start` GC
- [ ] Task: Implement CLI (`src/cli/main.ts`) for `check`, `snapshots`, `diff`, and `restore`
  - [ ] Write integration tests for `snapshots`, `diff <id>`, `restore <id> [--file] [--dry-run] [--yes]`, verifying pre-restore safety snapshot creation
  - [ ] Implement `src/cli/main.ts`
- [ ] Task: Phase Verification & Checkpoint (Refer to workflow.md)

---

## Phase 5: Offline Plugin & Configuration Security Auditor

- [ ] Task: Implement read-only discovery scanner (`src/audit/scan.ts`)
  - [ ] Create synthetic plugin fixtures in `test/fixtures/plugins/` (clean plugin, obfuscated hook, hardcoded secret, prompt injection/bidi rule, static `allow` hook, unpinned MCP, binary payload)
  - [ ] Write unit tests for discovering plugins, `hooks.json`, global/plugin `mcp_config.json`, `rules/*.md`, `skills/**/SKILL.md`, and hook scripts
  - [ ] Implement `src/audit/scan.ts`
- [ ] Task: Implement static audit rules (`src/audit/rules.ts`, `A001`–`A009`) and scoring/report renderer (`src/audit/report.ts`)
  - [ ] Write unit tests for all `A001`–`A009` detections, 100-point A–F grading, terminal table / `--json` / `--md` formats, and `--fail-on <severity>` exit codes
  - [ ] Implement `src/audit/rules.ts`, `src/audit/report.ts`, and wire `agy-guard audit` into `src/cli/main.ts`
- [ ] Task: Phase Verification & Checkpoint (Refer to workflow.md)

---

## Phase 6: MCP Server, Plugin Packaging & Installers

- [ ] Task: Implement hand-written zero-dep stdio JSON-RPC MCP server (`src/mcp/server.ts`)
  - [ ] Write protocol tests for `initialize`, `tools/list`, and `tools/call` for `agy_guard_check`, `agy_guard_audit`, `agy_guard_snapshots`, and `agy_guard_diff` (confirming `restore` is NOT exposed via MCP)
  - [ ] Implement `src/mcp/server.ts`
- [ ] Task: Create Antigravity plugin manifests and agent rules
  - [ ] Create `plugin.json`, `hooks.json`, `mcp_config.json`, `rules/AGENTS.md`
  - [ ] Build and verify unminified `dist/hook.mjs`, `dist/mcp-server.mjs`, `dist/cli.mjs`
- [ ] Task: Create cross-platform installers (`install.ps1`, `install.sh`) modeled after `agy-fast`
  - [ ] Test clean install and clean uninstall in an isolated temporary directory
- [ ] Task: Phase Verification & Checkpoint (Refer to workflow.md)

---

## Phase 7: Documentation & Repository Hardening

- [ ] Task: Author bilingual user and security documentation
  - [ ] Create `README.md` (English) and `README.zh-CN.md` (Simplified Chinese) with above-the-fold install, security model, and demo placeholder
  - [ ] Create `SECURITY.md` (threat model, fail-open rationale, private disclosure), `CONTRIBUTING.md`, `CHANGELOG.md`, `LICENSE` (MIT)
- [ ] Task: Add GitHub community & security governance files
  - [ ] Create `.github/ISSUE_TEMPLATE/` (bug report, feature request), `.github/PULL_REQUEST_TEMPLATE.md`
  - [ ] Create `.github/dependabot.yml`, `.github/workflows/codeql.yml`, `.github/workflows/release.yml` (with SHA256 checksums)
- [ ] Task: Final end-to-end verification (typecheck, build, full test suite, security self-test, hook benchmark)
- [ ] Task: Phase Verification & Checkpoint (Refer to workflow.md)
