# SafeLatch Safety Rules

When `SafeLatch` blocks (`deny`) or requests explicit confirmation (`force_ask`) for a tool call:

1. **Never attempt to evade or rephrase the blocked action** (e.g., do not rewrite a blocked shell command into another shell wrapper or encoding to slip past the rule).
2. **Explain clearly to the user**: state the rule ID (such as `G001`, `G004`, or `G101`) and the reason reported by `SafeLatch`.
3. **Ask the user how to proceed**: wait for explicit confirmation, or let the user adjust `.agents/safelatch.json` if the action is genuinely intended.

## Read-Only SafeLatch MCP Tools (`safelatch_guard`)

- `safelatch_audit`: Audit Antigravity, Claude Code, and Cursor plugins, hooks, MCP configs, rules, and skills offline, with Capabilities & Network X-Ray and optional SARIF 2.1.0 output.
- `safelatch_snapshots`: List recorded pre-write and shell-mutation snapshots for the workspace.
- `safelatch_diff`: Inspect line diffs between a recorded snapshot and current workspace files. (Restores are intentionally CLI-only via `npx safelatch restore`.)
- `safelatch_check`: Dry-run evaluate a shell command against `SafeLatch` rules before running it.
