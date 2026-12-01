# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `main` / `0.2.x` | :white_check_mark: |
| `0.1.x` (`agy-guard` legacy) | Security fixes migrated to `0.2.x` (`safelatch`) |

## Security Model

`SafeLatch` (`safelatch`) is built to be auditable, local-first, and minimally privileged:

- **Zero runtime dependencies**: Shipped bundles in `dist/` (`hook.mjs`, `mcp-server.mjs`, `cli.mjs`) are unminified ESM files with zero third-party runtime packages.
- **Zero network & zero subprocess guarantee**: Core source (`src/`), runtime wrapper scripts (`scripts/hook.mjs`), and built bundles (`dist/`) never import `child_process`, `node:net`, `node:http`, `node:https`, `node:tls`, `node:dns`, `dgram`, or call `fetch`. Automated tests verify this on every build.
- **100% offline & read-only auditing**: `safelatch audit` never executes scanned hook scripts, MCP servers, or binaries, and never uploads plugin manifests, skills, or configs to any external API.
- **Targeted self-defense (`G004`)**: Blocks runaway agents from disabling or deleting installed SafeLatch plugin hooks (`~/.gemini/config/plugins/safelatch`), agent-guard configs (`.agents/safelatch.json`, `~/.safelatch/config.json`), or running `agy plugin disable safelatch` / `safelatch uninstall`. Workspace configs cannot override or weaken `G001`–`G004`.
- **Non-invasive**: Never patches Antigravity, Claude Code, or Cursor host binaries, and never mutates other installed plugins.
- **CLI-only restore**: Snapshot restoration (`safelatch restore`) is intentionally excluded from MCP tools so autonomous agents cannot roll back workspace files without explicit human CLI action.
- **Permission preservation & fail-safe rationale**:
  - Because Antigravity `PreToolUse` treats an empty `{}` response as `deny`, `SafeLatch` defaults unflagged tool calls to `"decision": "ask"` (preserving Antigravity's native "Always Allow" UX without weakening host permission gates). Users can opt into `passDecision: "allow"` in global config if desired.
  - On unexpected internal errors, missing `dist/hook.mjs` bundles, or stdin timeouts, the wrapper `scripts/hook.mjs` and `PreToolUse` handler never emit `"allow"` blindly (defaulting to configured `passDecision` / `"ask"` and logging locally).

## Supply-Chain Controls

- All third-party GitHub Actions across `.github/workflows/*.yml` and `action.yml` are pinned to immutable 40-character Commit SHAs.
- GitHub Releases publish `SHA256SUMS.txt` covering built bundles, manifests, and installer scripts.
- Continuous OpenSSF Scorecard (`scorecard.yml`) and CodeQL (`codeql.yml`) run on `main`.

## Reporting a Vulnerability

Please **do not** open a public issue for suspected security vulnerabilities or rule-bypass reports.

Report privately via **GitHub Security Advisories**:

- https://github.com/safelatch-dev/safelatch/security/advisories/new

Include reproduction steps, platform/Node version, affected file paths, and potential impact.
