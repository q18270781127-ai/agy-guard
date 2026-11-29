# Changelog

All notable changes to `agy-guard` will be documented in this file.

## [0.1.0] - 2026-11-29

### Added
- **Runtime Guard (`PreToolUse` Hook)**: Deterministic rules `G001`–`G003` (`deny`) and `G101`–`G106` (`force_ask`) covering `sh`/`bash`/`cmd`/PowerShell destructive commands, download-to-shell pipes, credential paths, and out-of-workspace file writes.
- **Pre-Write Snapshot & Restore**: Content-addressed `sha256` blob store with Windows-safe IDs, strict quotas (5 MB/file, 50 MB/snapshot, 1 GB total, 7-day TTL), and CLI `snapshots`, `diff`, `restore` (with pre-restore safety backup).
- **Offline Plugin & Config Security Auditor**: Read-only rules `A001`–`A009` scanning Antigravity `plugin.json`, `hooks.json`, global and per-plugin `mcp_config.json`, `rules/*.md`, `skills/**/SKILL.md`, and referenced hook scripts with A–F grading and `--json` / `--md` / `--fail-on`.
- **Zero-Dep MCP Server & Installers**: Hand-written stdio JSON-RPC server exposing 4 read-only `agy_guard_*` tools plus cross-platform `install.ps1` and `install.sh`.
- **Bilingual Support**: English and Simplified Chinese (`lang: "auto" | "en" | "zh"`) messages and documentation.
