# Gatepost design

## Clean-room statement

Gatepost was built clean-room:

- The design input was a functional analysis of the scanner category
  (`docs/ANALYSIS-safe-anything.md`): what surfaces matter, what a
  finding should contain, how exit codes and baselines should behave,
  and where the category's known weaknesses are.
- No source code, regular expressions, rule implementations, or prose
  from any existing scanner were read into, copied into, or adapted
  into this repository. The analysis document was the only reference.
- All rule patterns here are original. Where a pattern matches a
  vendor token format (AWS, GitHub, Stripe, OpenAI, Anthropic,
  Slack), the format itself — prefix, character set, length — is a
  widely documented public fact published by the vendor; the pattern
  text is ours.
- Names, messages, remediation text, and documentation are original.

## Architecture

```
src/gatepost/
  models.py    Rule and Finding dataclasses, severities, fingerprints, masking
  rules/       Original rule packs: secrets (12), code (12), agent (7), config (8)
  engine.py    Walker, .gitignore handling, matching, suppression, dedupe, baselines
  taint.py     Intra-file taint heuristic for Python and JavaScript
  report.py    Text, JSON, and SARIF 2.1.0 reporters
  cli.py       Argument parsing and exit-code policy
```

The engine is patterns-first: each rule is a compiled regular
expression applied per line to files selected by glob and optional
path fragments. One rule kind (`missing_pattern`) fires when something
that *should* be present is absent (a Dockerfile that never leaves
root). Parsing is used only where a line pattern cannot express the
check at all — currently just the taint pass's assignment tracking.

### Walker

- Recursive walk from the scan root; directory pruning for vendor and
  build output and for credential folders, which are never opened.
- Binary detection by extension and by NUL byte in the first 8 KB;
  UTF-8 (with BOM) and UTF-16 (with BOM) decoding.
- Files over the size cap (2 MB default) are not scanned and are
  recorded as incomplete, which forces exit code 2.
- `.gitignore` files in the root and nested directories are applied
  best-effort: comments and blank lines skipped, `*`/`**` globs and
  directory patterns supported, negation (`!`) **not** supported.

### Findings, fingerprints, deduplication

A finding carries rule id, pack, severity, CWE, relative path, line,
message, remediation, display evidence (masked for secret rules), and
a fingerprint: SHA-256 over rule id + path + normalized matched
evidence + normalized text of the flagged line. Normalization
collapses whitespace and case. The line number is excluded on
purpose: a baseline keyed on fingerprints keeps suppressing a known
finding when code moves around it. The trade-off is that editing the
flagged line changes the fingerprint and the finding resurfaces —
accepted, because an edited flagged line deserves a fresh look.

Rules that detect the same underlying issue declare a shared dedupe
group (the regex SQL rule and the taint SQL rule share
`sql-injection`; likewise for command injection). Duplicates on the
same line of the same file collapse to the highest-severity finding,
and the report counts how many were collapsed.

### Taint heuristic

Implemented in `taint.py` for Python and JavaScript/TypeScript:

- Sources: web request objects (`request.args`, `req.query`, ...),
  `input()`, `sys.argv`, `process.argv`, `prompt()`.
- Propagation: line-by-line assignment tracking. A variable becomes
  tainted when its assigned expression mentions a source or a tainted
  variable (outside string literals; `{...}` interpolation segments
  are honoured). A clean reassignment clears it.
- Sinks: SQL execution and command execution calls. Only the *first*
  argument is judged — a tainted value bound as a parameter after the
  statement text is the safe pattern — and an argv-array first
  argument (no shell) is treated as safe.

Limits, deliberately accepted for an MVP heuristic: no cross-function
or cross-file flow, no aliasing or object-property tracking, no
sanitizer recognition (a value passed through any function keeps its
taint), no control-flow sensitivity. It over-reports rather than
under-reports within a single file.

### Exit-code policy

- 2 if the scan was incomplete (unreadable or oversized files), with
  reasons in every report format. Incompleteness outranks findings:
  a partial scan must never present as a verdict.
- Else 1 if any reported finding meets the `--fail-on` threshold
  (default `high`).
- Else 0.

## Improvements over the analyzed design

Implemented in this MVP:

1. **Finding lifecycle**: stable fingerprints, baselines that survive
   line moves, and cross-rule deduplication. (The analyzed design had
   baselines but no fingerprints/dedupe story.)
2. **Intra-file taint** for the multi-line construction/execution
   flows that pure line patterns miss — the analyzed design's own
   documented blind spot.
3. **Secret masking in every reporter**, including SARIF snippets.

Planned next phases:

1. **Dependency scanning** against a public advisory database (OSV)
   for common lockfiles — the analyzed design's fourth surface area
   that this MVP does not yet cover.
2. **Generic secret detection** scored by variable-name context and
   Shannon entropy, to catch credential formats no one has written a
   prefix pattern for.
3. **Deeper C#/.NET pack** (Razor encoding, Identity password
   hashing, authorization attributes) — a coverage gap in the
   category generally, and this project's home turf.
4. **Agent-code checks**: dangerous patterns in the code an agent
   runs (shell tools without allow-lists, file tools without path
   jails), beyond today's config-file checks.
5. **Distribution**: an MCP server mode and a GitHub Action wrapper,
   plus `.gitignore` negation support.
6. **Cross-file taint** and sanitizer modelling if the heuristic
   proves itself in real codebases.

## Non-goals for the MVP

- Full parsing or dataflow analysis per language.
- Network calls of any kind during a scan.
- Auto-remediation or code modification.
