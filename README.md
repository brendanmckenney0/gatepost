# Gatepost

> **Working name.** "Gatepost" is a placeholder chosen during the
> first build session. It has not been checked for collisions
> (package registries, trademarks, existing projects) and may change.

Gatepost is a security scanner you run against a folder:

```bash
gatepost .
```

One pass checks four surfaces that usually need four different tools:

- **Code** — SQL and command injection, `eval`, raw-HTML XSS sinks,
  disabled TLS verification, weak hashes, unverified JWTs, insecure
  randomness, debug mode, unsafe deserialization (Python, JavaScript,
  TypeScript, C#, and a few neighbours).
- **Secrets** — committed AWS, GitHub, Stripe, OpenAI, Anthropic, and
  Slack credentials, private keys, hardcoded passwords, credentials
  embedded in URLs, real values in `.env` files, and secrets hiding
  behind public env prefixes such as `NEXT_PUBLIC_`.
- **AI-agent configuration** — the files that decide what a coding
  agent may do: MCP server configs and agent/editor settings.
  Permission bypasses, plaintext credentials in MCP config, unpinned
  MCP servers, `curl | sh` hooks, references to `~/.ssh` and cloud
  credential folders, invisible Unicode in instruction files, and
  wildcard shell grants.
- **Infrastructure config** — Dockerfiles, Docker Compose, GitHub
  Actions workflows, and Terraform: unpinned images and actions,
  privileged containers and Docker-socket mounts, script injection
  from workflow event data, world-open CIDRs, and images that never
  drop root.

Every finding names the file and line, the rule, a CWE, why it
matters, and how to fix it. Secret values are masked in every output
format.

## Clean-room statement

Gatepost is an original implementation. It was designed from a
functional analysis of the problem space (what a scanner in this
category should check, and where that category falls short), written
before any code here existed. No code, rule text, regexes, or prose
were copied from any existing scanner. Secret-format patterns are
written from widely documented public vendor token formats (prefix,
character set, and length as published by the vendors). See
`docs/DESIGN.md` for the architecture and the improvement plan.

## Install

Requires Python 3.10+. No runtime dependencies.

```bash
pip install .
gatepost --help
```

Without installing, from a clone:

```bash
PYTHONPATH=src python3 -m gatepost .
```

## Usage

```bash
gatepost .                          # human-readable report
gatepost . --format json            # machine-readable (includes an "incomplete" list)
gatepost . --format sarif           # SARIF 2.1.0 for GitHub code scanning
gatepost . --severity medium        # hide low-severity noise (all severities are low+ by default)
gatepost . --fail-on critical       # exit 1 only on critical findings
gatepost . --write-baseline gatepost-baseline.json   # snapshot current findings
gatepost . --baseline gatepost-baseline.json         # fail only on new findings
gatepost --list-rules               # all 39 rules
```

### Exit codes

| Code | Meaning |
|---|---|
| 0 | No findings at or above the `--fail-on` threshold (default: high) |
| 1 | Findings at or above the threshold |
| 2 | The scan was **incomplete** — a file could not be read or exceeded the size cap. The report says which and why, so an incomplete scan never looks like a clean one |

### Suppression

```python
eval(user_code)  # gatepost:ignore code.eval-exec
```

Put `gatepost:ignore` on the offending line or on its own comment
line directly above it. Follow it with rule ids to suppress only
those rules; with no ids it suppresses everything on that line. An
id that is not a real rule suppresses nothing, so typos stay visible.

### Baselines

A baseline stores finding *fingerprints* (rule id + file + normalized
evidence and line text, deliberately **not** the line number), so a
known finding stays suppressed when unrelated lines are added above
it. Editing the flagged line itself changes its fingerprint and the
finding resurfaces — see `docs/DESIGN.md` for the trade-off.

## What makes this different from a plain pattern scanner

- **Fingerprints and deduplication.** Findings carry stable
  fingerprints, and overlapping rules that detect the same underlying
  issue on the same line are collapsed into one finding, so reports
  and baselines stay meaningful across runs.
- **A small taint pass.** For Python and JavaScript, Gatepost tracks
  simple assignments from request/input sources to SQL and command
  sinks within a file, and flags flows that line patterns cannot see
  (`cmd = "ping " + host` on one line, `os.system(cmd)` on the next).
  It is a heuristic with documented limits, not a dataflow engine.
- **Agent-setup checks.** The config files that grant an AI agent its
  permissions are scanned with the same rigour as application code.
- **Honest incompleteness.** Exit code 2 and an explicit incomplete
  list instead of a false all-clear.

## Scan behaviour

- Skips vendor/build output (`node_modules`, `target`, `vendor`,
  `dist`, `build`, `bin`, `obj`, `.venv`, and similar) and never opens
  credential folders (`.ssh`, `.aws`, `.gnupg`, `.azure`, `.kube`).
- Skips binary files and files over 2 MB (reported as incomplete).
- Respects `.gitignore` files inside the scanned tree on a
  best-effort basis (negation patterns are not supported yet).

## Development

```bash
PYTHONPATH=src:. python3 -m unittest discover -s tests -t .
```

The test suite (stdlib `unittest`, so it also runs under `pytest`)
covers every rule with a positive and a safe-look-alike negative
case, plus the walker, suppression, baselines, taint pass, reporters,
and exit codes. `tests/fixtures/` contains deliberately vulnerable
and clean trees used by the tests and by `docs/VALIDATION.md`.

## Status

MVP. Known gaps, in priority order: dependency/vulnerability
scanning against a public advisory database, a generic
high-entropy secret detector, deeper C# coverage, cross-file taint,
and MCP-server/GitHub-Action wrappers. The full list and rationale
are in `docs/DESIGN.md`.
