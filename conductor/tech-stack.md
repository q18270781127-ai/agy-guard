# Technology Stack: agy-guard

## Language & Runtime

- **Language**: TypeScript 5 (`strict: true`, `ES2022` target, `NodeNext` module resolution).
- **Runtime**: Node.js `>= 20.0.0`, native ESM (`"type": "module"`).

## Build & Distribution

- **Bundler**: `esbuild` producing **unminified, human-auditable** single-file ESM bundles committed to `dist/`:
  - `dist/hook.mjs`
  - `dist/mcp-server.mjs`
  - `dist/cli.mjs`
- **Dependencies**:
  - **Zero runtime dependencies** (`dependencies` omitted/empty in `package.json`).
  - `devDependencies` strictly limited to `typescript`, `esbuild`, and `@types/node`.
- **Distribution**: GitHub repository (native Antigravity plugin via `install.ps1` / `install.sh` / `git clone`) and npm package with `--provenance` (in release phase).

## Quality & Testing

- **Test Runner**: Built-in `node:test` + `node:assert/strict`. Test files compiled to `.test-dist/` via `esbuild` and executed with `node --test`.
- **Type Checking**: `tsc --noEmit`.
- **Security Self-Test**: Automated static test verifying `src/` and `dist/` contain zero references to `child_process`, `node:net`, `node:http`, `node:https`, `node:tls`, `node:dns`, `dgram`, or `fetch(`.
- **CI/CD**: GitHub Actions matrix across `ubuntu-latest`, `macos-latest`, and `windows-latest` on Node 20 and Node 22.
