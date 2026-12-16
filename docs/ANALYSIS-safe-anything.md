# Analysis: erkamyaman/safe-anything (public sources only)

Analyzed 2026-12-16 from the public GitHub repo: README, docs/rules.md,
docs/adr/0001-patterns-first.md, and the file tree. No source code was
copied into this project; this document is a functional analysis for a
clean-room rebuild.

## What it is

- Repo: github.com/erkamyaman/safe-anything — created 2026-11-22,
  1,203 stars / 167 forks in under a month, MIT license, 100% Rust,
  ~3.4 MB repo, single author.
- One-command security reviewer: `safe-anything .` scans a folder with
  no config, no account, no upload. Findings carry file, line, reason,
  and a fix suggestion, each mapped to CWE + OWASP.
- Distribution: cargo install, npm wrapper (npx), native binaries,
  GitHub Action, Claude Code plugin, and an MCP server mode.

## What it scans (4 surfaces)

1. **Code** — injection, XSS, eval, SSRF, path traversal, weak crypto,
   unsafe deserialization, etc. across ~10 languages.
2. **Secrets** — provider key formats (AWS, GitHub, Stripe, OpenAI,
   Anthropic, Slack, ~45 more), private keys, hardcoded passwords,
   connection-string credentials, and .env hygiene (committed env
   files, real values in .env.example, secrets under public env
   prefixes like NEXT_PUBLIC_).
3. **Stack/config** — Dockerfile, Docker Compose, GitHub Actions,
   Kubernetes, Terraform, nginx, Android/iOS settings; dependencies
   checked against OSV.dev from 15 lockfile formats.
4. **AI agent setups** — the differentiator. MCP server configs,
   Claude Code / Codex / Cursor / Gemini / OpenCode settings, hooks,
   and skills: bypassPermissions, auto-approved MCP servers, plaintext
   secrets in .mcp.json, unpinned MCP servers, curl|sh in hooks,
   skills that read ~/.ssh, hidden/invisible Unicode, prompt-injection
   instruction text.

## Rule inventory (115 total, from docs/rules.md)

| Pack | Count | Examples |
|---|---|---|
| Secrets | 50 | aws-access-key, github-token, stripe-live-key, openai-key, private-key, env-file, public-env-secret |
| Code | 25 | sql-injection, command-injection, eval, xss-* (6 variants), ssrf, path-traversal, jwt-none, weak-hash, unsafe-deserialization, template-injection |
| Config | 19 | docker-root-user, docker-socket-mount, gha-script-injection, gha-unpinned-action, k8s-host-access, tf-open-ingress, tf-public-bucket, weak-tls-version |
| Agent | 11 | bypass-permissions, mcp-auto-approve, mcp-plaintext-secret, mcp-unpinned, remote-script, hidden-unicode, prompt-injection, sensitive-file-access, unrestricted-shell |
| Mobile | 9 | Android/iOS settings (cleartext traffic, exported components, etc.) |
| Dependencies | 1 | OSV.dev lookup over lockfiles (the "rule" is the service) |

## Architecture (from file tree + ADR 0001)

- Single Rust binary; modules: engine.rs (walker + matcher), rules.rs
  + rules/{code,secrets,agent,config,mobile}.rs, deps.rs (OSV),
  report.rs, sarif.rs, mcp.rs, refs.rs.
- **Design decision (their ADR 0001): patterns first.** Compiled
  regexes matched against whole files; real parsing only where regex
  can't decide (MCP JSON/TOML configs, Dockerfile stages, lockfiles).
  Rationale: one small engine for 10 languages, very fast (1,200
  files in 0.03–0.13 s), each rule extended via a fixture.
- **Admitted cost: no dataflow.** A rule sees one match in isolation:
  `exec(cmd)` is NOT flagged unless the command string is built in the
  same expression; HTML built from trusted constants is flagged like
  HTML built from user input. They manage the noise with "safe
  look-alike" fixtures per rule.
- Scan hygiene: respects nested .gitignore (but deliberately not
  ignores above the scan root or global gitignore), skips vendor/build
  dirs and credential folders (.ssh/.aws/.kube are never opened),
  2 MB per-file cap (64 MB for lockfiles), binary detection, UTF-16
  BOM decoding.
- Suppression: inline `safe-anything:ignore` comments, optionally
  scoped to rule IDs; a typo'd ID silences nothing (fail-visible).
- Test/fixtures handling: in tests only real provider keys and
  private keys count unless --include-tests.
- Baselines: --write-baseline saves current findings so CI fails only
  on new ones.
- Exit codes with semantics: 1 = high/critical found; 2 = scan
  INCOMPLETE (OSV unreachable, unreadable file, oversized lockfile),
  and the report says so instead of claiming "no problems."
  --fail-on lets you choose the threshold; --offline skips deps.
- Output: human report, --json (with an `incomplete` list), --sarif
  for GitHub code scanning.

## Why it got popular (assessment)

1. **The agent-setup pack is the wedge.** Nobody else in the
   last-month chart scans the config files that decide what an AI
   agent may do. It scans the scanner-users' own new risk surface.
2. **Zero-friction:** one command, no config, no account, fast enough
   to run on every save/commit; cargo + npx + Action + plugin + MCP
   means it meets users in every workflow they already have.
3. **Docs as marketing:** a generated rule catalog where every rule
   links to the OWASP cheat sheet for the fix; a demo GIF scanning
   OWASP Juice Shop with real findings in 0.03 s.
4. **Honesty as a feature:** exit code 2 / "scan did not finish"
   instead of a false all-clear; secrets masked in output; an
   explicit privacy doc. This is the same lesson as our vuln-lab
   baseline: tools that admit their limits get trusted.

## Weaknesses / improvement opportunities (for our rebuild)

1. **No dataflow at all** (their own ADR admits it). A lightweight
   intra-file taint pass — track simple assignments from request
   input sources to sinks within one file — would catch the
   `cmd = build(user); exec(cmd)` cases they miss and cut the
   trusted-constant false positives. This is the headline improvement.
2. **Thin .NET/C# coverage.** The code pack is JS/Python/web-centric;
   C# appears mostly via generic patterns. First-class C# rules
   (parameterized-query checks, Razor encoding, Identity password
   hashing, [Authorize] coverage heuristics) are an open lane and
   Brendan's home turf.
3. **No finding lifecycle.** Findings are a report, not a workflow:
   no stable fingerprints, no dedupe across scanners, no SLA/aging
   view. Bolting on fingerprinting + dedupe (the exact problem our
   lab hit with CVE-2024-21319 under two IDs) turns a scanner into a
   vuln-management tool — and it's Brendan's Project 3 thesis.
4. **Secrets rules are format-only.** No entropy scoring or
   context scoring for generic secrets, so unknown-format keys slip
   through unless the variable name looks credential-ish. A scored
   generic detector (name + entropy + context) improves recall.
5. **Agent pack covers settings files, not agent *code*.** No checks
   for dangerous patterns in the agent's own tool implementations
   (shell tool without allowlist, file tool without path jail) beyond
   config. Extending agent rules into code is open territory.
6. **Single-language ecosystem bet (Rust).** Great for speed, but the
   contributor funnel is smaller than Python. A Python engine with a
   clean rule DSL trades raw speed for hackability — the right trade
   for a portfolio/community project at this scale.
