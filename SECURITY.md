# Security Policy

## Supported Versions

| Version | Supported |
| :--- | :---: |
| `main` / `0.1.x` | :white_check_mark: |

## Security Model

`agy-guard` is built to be auditable, local-first, and minimally privileged:

- **Zero runtime dependencies**: Shipped bundles in `dist/` (`hook.mjs`, `mcp-server.mjs`, `cli.mjs`) are unminified ESM files with zero third-party runtime packages.
- **Zero network & zero subprocess guarantee**: Core source (`src/`) and built bundles (`dist/`) never import `child_process`, `node:net`, `node:http`, `node:https`, `node:tls`, `node:dns`, `dgram`, or call `fetch`. Automated tests verify this on every build.
- **100% offline & read-only auditing**: `agy-guard audit` never executes scanned hook scripts, MCP servers, or binaries, and never uploads plugin manifests, skills, or configs to any external API.
- **Non-invasive**: Never patches Antigravity host binaries or modifies other installed plugins.
- **CLI-only restore**: Snapshot restoration (`agy-guard restore`) is intentionally excluded from MCP tools so autonomous agents cannot roll back workspace files without explicit human CLI action.
- **Permission preservation & fail-open rationale**:
  - Because Antigravity `PreToolUse` treats an empty `{}` response as `deny`, `agy-guard` defaults unflagged tool calls to `"decision": "ask"` (respecting Antigravity's native "Always Allow" cache without weakening host permission gates). Users can opt into `passDecision: "allow"` in config if desired.
  - On unexpected internal errors or stdin timeouts, `PreToolUse` fails open to the configured `passDecision` and logs the error locally so a guard bug cannot lock a developer out of their workspace.

## Reporting a Vulnerability

Please **do not** open a public issue for suspected security vulnerabilities or rule-bypass reports.

Report privately via **GitHub Security Advisories**:

- https://github.com/q18270781127-ai/agy-guard/security/advisories/new

Include reproduction steps, platform/Node version, affected file paths, and potential impact.
