# Offline audit benchmark

Run from the repository root.

```bash
npm run bench:audit
```

The dataset contains 36 synthetic targets across Antigravity, Claude Code, and Cursor. The runner copies each target into a temporary directory, materializes the size and binary-header fixtures, and calls the same audit API as the CLI. It reads fixture data without executing fixture launchers. A case counts at most once per rule even when the rule emits multiple findings.

These results are from a local run on win32 x64 with Node v24.12.0.

- 12 benign targets and 24 targets with expected findings.
- 0/4 standard HTTPS targets triggered an unexpected A004 finding (0%).
- Credential redaction passed in table, Markdown, JSON, and SARIF.
- In-process audit latency was p50 32.73 ms and p95 71.58 ms. The timer covers the audit call.
- The benchmark Node process reported peak RSS of 55308 KiB, including the runner and its audit bundle.

| Rule | True positives | False positives | False negatives |
| --- | ---: | ---: | ---: |
| A001 | 2 | 0 | 0 |
| A002 | 2 | 0 | 0 |
| A003 | 3 | 0 | 0 |
| A004 | 8 | 0 | 0 |
| A005 | 2 | 0 | 0 |
| A006 | 3 | 0 | 0 |
| A007 | 1 | 0 | 0 |
| A008 | 2 | 0 | 0 |
| A009 | 1 | 0 | 0 |

The results describe this synthetic dataset. Production accuracy and latency depend on the configuration and environment.
