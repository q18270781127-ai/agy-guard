# Product Guidelines: agy-guard

## Voice & Tone

- **Calm, factual, and precise**: Avoid alarmism or sensational security jargon. State concrete risks and verifiable evidence.
- **Actionable block messages**: Every `deny` or `force_ask` message must clearly include three elements:
  1. **Why** the action was flagged (exact matched risk).
  2. **Rule ID** (e.g., `G001`).
  3. **How to allow** or override it safely (config key or allowlist entry).

## Internationalization (i18n)

- Built-in bilingual support: English (`en`) and Simplified Chinese (`zh`).
- Config option `lang`: `"auto" | "en" | "zh"` (default `"auto"`).
- When `"auto"`, detect locale via `Intl.DateTimeFormat().resolvedOptions().locale`; select `zh` if the locale starts with `"zh"`, otherwise `en`.

## Documentation & First-Impression UX

- Bilingual documentation: `README.md` (English) and `README.zh-CN.md` (Simplified Chinese).
- README above-the-fold structure:
  1. Concise value proposition + badges.
  2. Short GIF demo showing live `PreToolUse` interception + one-command snapshot restore.
  3. One-line install command (`install.ps1` / `install.sh`).
  4. Clear, auditable security commitments (zero runtime deps, zero network, zero child processes, unminified ESM bundles).
