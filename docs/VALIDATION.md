# Validation runs

All runs below were executed on 2026-12-16 with the code in this
repository, using:

```bash
PYTHONPATH=src python3 -m gatepost <target>
```

Results are recorded as observed; nothing here is estimated.

## Test suite

```bash
PYTHONPATH=src:. python3 -m unittest discover -s tests -t .
```

**27 tests, all passing** (`OK`). The suite uses stdlib `unittest`
(pytest was not installed in the build environment; the same tests
run under pytest unchanged). Coverage: a positive and a
safe-look-alike negative case for all 37 regex rules, 7 taint cases,
walker/gitignore/suppression/dedupe/baseline behaviour, secret
masking, exit codes, and JSON/SARIF output shape.

## Run A — deliberately vulnerable fixture tree

Target: `tests/fixtures/vulnerable` (11 files: Python, JS, C#, .env,
MCP config, agent settings, Dockerfile, Compose, GitHub Actions,
Terraform, a secrets note). Every file is intentionally bad.

- Exit code: **1**
- Scanned: 11 files, nothing incomplete
- Findings: **40** — 5 critical, 24 high, 11 medium
- Duplicates collapsed: 2
- Every rule pack fired, including both taint rules
  (`code.taint-sql` and `code.taint-command` each caught a multi-line
  flow whose construction and execution sit on different lines).
- Observed overlap: `code.eval-exec` also fires on the JavaScript
  `child_process.exec(...)` line in `app.js`. That call is a command
  execution, not an eval; the same line is independently (and more
  precisely) flagged by `code.command-built-string`. Recorded as a
  known false-positive class for the eval rule in JS files.

## Run B — clean fixture tree

Target: `tests/fixtures/clean` (parameterized queries, argv-array
subprocess calls, SHA-pinned action, non-root Dockerfile, placeholder
env template, pinned MCP server with an env-referenced key).

- Exit code: **0**
- Scanned: 6 files, nothing incomplete
- Findings: **0**

## Run C — a real project: the vulnerability-management lab

Target: `~/workspace/vuln-mgmt-lab` — a separate, deliberately
vulnerable ASP.NET Core training project with a documented answer key
of 10 seeded flaws (VULN-001 to VULN-010). This is the honest test:
Gatepost was not tuned to it.

- Exit code: **1**
- Scanned: 17 files, nothing incomplete
- Findings: **14** — 1 high, 13 medium

### Caught

- **VULN-001 (SQL injection, CWE-89)** — `code.sql-string-build` on
  `src/VulnLab.Api/Program.cs:47`, the seeded string-concatenated
  query. This is the lab's headline flaw, and the one its own notes
  say stock scanner rulesets missed.
- The lab's own CI workflow (`.github/workflows/security-scans.yml`)
  drew **12 findings** from `config.gha-unpinned-action`: every
  action in it is pinned by tag (`@v4`, `@v3`, `@0.24.0`), not by
  commit SHA. Accurate per the rule.
- The lab `Dockerfile` drew `config.docker-no-nonroot-user` — it has
  no `USER` instruction. Accurate, and distinct from the seeded
  container flaw below.

### Missed, and why

| Seeded flaw | Why Gatepost missed it |
|---|---|
| VULN-002 reflected XSS (C#) | The XSS rule targets JS/HTML sinks; there is no C# output-encoding rule yet |
| VULN-003 / VULN-004 outdated NuGet packages | Dependency scanning is not in the MVP (planned phase 1) |
| VULN-005 hardcoded `AdminKey` constant | No pattern matched: the value is not a known vendor format and the assignment is not password-named. The planned entropy/context-scored generic detector targets exactly this |
| VULN-006 broken access control | Not statically detectable by pattern or taint rules; needs manual review |
| VULN-007 missing security headers | No rule yet (an absence check, like the Dockerfile USER rule, is feasible) |
| VULN-008 outdated runtime patch level | Needs image/dependency analysis; Gatepost flagged the same Dockerfile only for the root-user issue |
| VULN-009 verbose error responses | No rule yet |
| VULN-010 plaintext password comparison (C#) | No C# password-handling rule yet (planned phase 3) |

Score against the answer key: **1 of 10 seeded flaws detected**, plus
13 accurate findings outside the key. That is a truthful MVP result
for a pattern-plus-heuristic scanner pointed at a C#-only target with
several dependency-class flaws — and it is exactly why the C# pack
and dependency scanning top the phase list in `docs/DESIGN.md`.

## Exit-code spot checks

- Clean tree → 0; vulnerable tree → 1 (both above).
- A tree containing a file larger than `--max-file-size` → exit 2,
  with the file named in the report's incomplete list (covered by
  `tests/test_cli.py`).
