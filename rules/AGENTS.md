# agy-guard Safety Rules

When `agy-guard` blocks (`deny`) or requests explicit confirmation (`force_ask`) for a tool call:

1. **Never attempt to evade or rephrase the blocked action** (e.g., do not rewrite a blocked shell command into another shell wrapper or encoding to slip past the rule).
2. **Explain clearly to the user**: state the rule ID (such as `G001` or `G101`) and the reason reported by `agy-guard`.
3. **Ask the user how to proceed**: wait for explicit confirmation, or let the user adjust `.agents/agy-guard.json` if the action is genuinely intended.

## Read-Only Guard MCP Tools (`agy-guard_guard`)

- `agy_guard_check`: Dry-run evaluate a command against `agy-guard` rules before running it.
- `agy_guard_audit`: Audit installed Antigravity plugins, hooks, MCP configs, rules, and skills offline.
- `agy_guard_snapshots`: List recorded pre-write and pre-delete snapshots for the workspace.
- `agy_guard_diff`: Inspect line diffs between a snapshot and current workspace files. (Restores are intentionally CLI-only via `agy-guard restore`.)
