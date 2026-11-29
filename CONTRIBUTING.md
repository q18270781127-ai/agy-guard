# Contributing to agy-guard

Thank you for contributing to `agy-guard`!

## Development Setup

Requirements: **Node.js >= 20** and **Git**.

```bash
git clone https://github.com/q18270781127-ai/agy-guard.git
cd agy-guard
npm install
npm run typecheck
npm test
```

## Guidelines

1. **Zero runtime dependencies**: Do not add runtime `dependencies` to `package.json`.
2. **Zero network / subprocesses in `src/`**: All runtime modules in `src/` must remain strictly local and pass `test/security-self-check.test.ts`.
3. **Rebuild `dist/`**: Always run `npm run build` (or `npm test`) before committing changes to `src/` so the unminified ESM bundles in `dist/` stay in sync.
4. **Corpus discipline**: Every new Guard rule (`G...`) or fix must add cases to `test/fixtures/dangerous-commands.json` and/or `test/fixtures/benign-commands.json` while keeping **0 false positives**.
5. **Follow TDD**: Write failing unit tests before implementing changes.
