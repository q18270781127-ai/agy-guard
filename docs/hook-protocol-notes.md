# Antigravity `PreToolUse` Hook Protocol Notes

> Verified on 2026-11-29 (Windows 11, Node.js v24.12.0, Google Antigravity 2.0) via an isolated workspace probe hook (removed immediately after testing).

## Observed Tool Names & Argument Keys

| Category | `toolCall.name` | Observed `toolCall.args` keys |
| :--- | :--- | :--- |
| Shell command | `run_command` | `CommandLine`, `WaitMsBeforeAsync`, `toolSummary` |
| Write file | `write_file` | `Path`, `Content`, `Overwrite` |
| Edit file | `edit_file` | `Path`, `Target`, `Replacement` |
| Read file | `read_file` | `Path` |
| MCP tool | `mcp_<server>_<tool>` (e.g. `mcp_agy-fast_fast_batch_search`) | Tool-specific arguments |

Common top-level `stdin` fields: `artifactDirectoryPath`, `conversationId`, `cwd`, `hookEventName`, `lastUserInput`, `modelName`, `stepIdx`, `toolCall`, `transcriptPath`, `workspacePaths`.

## Decision Protocol Findings

1. **Empty `{}` is treated as `deny`**: Returning `{}` without a `decision` field caused Antigravity to block tool execution (`tool call denied by pre-tool hook:`). Therefore `PreToolUse` handlers MUST always emit an explicit `decision` (`"deny"`, `"force_ask"`, `"ask"`, or `"allow"`).
2. **`deny` with `reason` works as documented**: Returning `{"decision":"deny","reason":"..."}` immediately blocks the tool call and displays the reason string.
3. **Default pass behavior in `agy-guard`**: To avoid bypassing native permission prompts, non-flagged calls default to `{"decision":"ask"}` (respects Antigravity's native "Always Allow" cache), with `passDecision: "ask" | "allow"` configurable by the user.
4. **Hook loading**: Workspace `.agents/hooks.json` is loaded on new session start (not mid-session hot-reloaded) and takes effect immediately upon removal.

## Latency Baseline (Windows)

Measured across 8 invocations (Node ESM startup + JSON stdin parse + file append): `40–70 ms` (median `41.5 ms`, p95 `70 ms`), well within the `≤ 150 ms` p95 target.
