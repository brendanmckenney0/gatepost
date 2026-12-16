"""Gatepost scan engine: walker, ignore handling, rule matching,
suppression, deduplication, and baselines."""

from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import taint
from .models import Finding, Rule, fingerprint_for, mask_evidence
from .rules import ALL_RULES, RULES_BY_ID

SKIP_DIRS = {
    ".git", ".hg", ".svn",
    "node_modules", "target", "vendor", "dist", "build", "out",
    "bin", "obj", ".next", ".venv", "venv", "__pycache__",
    "Pods", ".gradle", ".cache", ".tox",
    # Credential folders are never opened by a scan.
    ".ssh", ".gnupg", ".aws", ".azure", ".kube",
}

BINARY_EXTS = {
    ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".svgz",
    ".woff", ".woff2", ".ttf", ".otf", ".eot",
    ".zip", ".tar", ".gz", ".bz2", ".xz", ".7z", ".rar",
    ".mp3", ".mp4", ".mov", ".avi", ".mkv", ".wav",
    ".class", ".jar", ".war", ".dll", ".exe", ".so", ".dylib", ".o", ".a",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".pyc", ".sqlite", ".db", ".bin", ".dat",
}

DEFAULT_MAX_FILE_SIZE = 2_000_000

_IGNORE_MARKER = re.compile(r"gatepost:ignore\b[ \t]*([A-Za-z0-9_.\-, ]*)")
_COMMENT_ONLY_PREFIX = re.compile(r"^\s*(?:#|//|--|/\*|\*|<!--)\s*gatepost:ignore\b")


@dataclass
class ScanResult:
    root: str
    findings: list[Finding] = field(default_factory=list)
    scanned_files: int = 0
    incomplete: list[dict] = field(default_factory=list)
    suppressed_count: int = 0
    deduped_count: int = 0
    baselined_count: int = 0


# ---------------------------------------------------------------------------
# .gitignore handling (best-effort subset)
# ---------------------------------------------------------------------------

def _load_ignore_file(path: Path) -> list[str]:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    patterns = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or line.startswith("!"):
            # Negation is intentionally unsupported (documented).
            continue
        patterns.append(line)
    return patterns


def _ignore_match(rel_posix: str, base_rel: str, pattern: str) -> bool:
    """Match one pattern from the .gitignore in directory `base_rel`
    against `rel_posix` (path relative to the scan root)."""
    if base_rel:
        if rel_posix != base_rel and not rel_posix.startswith(base_rel + "/"):
            return False
        sub = rel_posix[len(base_rel):].lstrip("/")
    else:
        sub = rel_posix
    pat = pattern.strip()
    dir_only = pat.endswith("/")
    pat = pat.strip("/")
    if not pat:
        return False
    if "/" in pat:
        return fnmatch.fnmatch(sub, pat) or fnmatch.fnmatch(sub, pat + "/**")
    # No slash: matches any path component (file or directory name).
    parts = sub.split("/")
    candidates = parts if dir_only else parts
    return any(fnmatch.fnmatch(part, pat) for part in candidates)


def _is_ignored(rel_posix: str, ignore_stack: list[tuple[str, list[str]]], is_dir: bool) -> bool:
    for base_rel, patterns in ignore_stack:
        for pattern in patterns:
            if _ignore_match(rel_posix, base_rel, pattern):
                return True
    return False


# ---------------------------------------------------------------------------
# File reading
# ---------------------------------------------------------------------------

def _decode(data: bytes) -> str | None:
    if data.startswith(b"\xff\xfe") or data.startswith(b"\xfe\xff"):
        try:
            return data.decode("utf-16")
        except UnicodeDecodeError:
            return None
    try:
        return data.decode("utf-8-sig")
    except UnicodeDecodeError:
        return None


# ---------------------------------------------------------------------------
# Suppression
# ---------------------------------------------------------------------------

def _parse_suppressions(lines: list[str]) -> dict[int, set[str] | None]:
    """Map 1-based line numbers to suppressed rule ids.

    A value of None means "all rules". `gatepost:ignore` on its own
    comment line also covers the following line. Unknown rule ids are
    kept in the set; they simply never match a real rule, so a typo
    suppresses nothing.
    """
    result: dict[int, set[str] | None] = {}

    def add(line_no: int, ids: set[str] | None) -> None:
        if line_no < 1:
            return
        if line_no not in result:
            result[line_no] = ids
            return
        existing = result[line_no]
        if existing is None or ids is None:
            result[line_no] = None
        else:
            result[line_no] = existing | ids

    for idx, line in enumerate(lines, start=1):
        match = _IGNORE_MARKER.search(line)
        if not match:
            continue
        raw = match.group(1).strip()
        ids = {tok for tok in re.split(r"[,\s]+", raw) if tok and "." in tok}
        entry: set[str] | None = ids if ids else None
        add(idx, entry)
        if _COMMENT_ONLY_PREFIX.match(line):
            add(idx + 1, entry)
    return result


# ---------------------------------------------------------------------------
# Rule matching helpers
# ---------------------------------------------------------------------------

def _rule_applies(rule: Rule, rel_posix: str) -> bool:
    name = rel_posix.rsplit("/", 1)[-1]
    glob_ok = any(
        fnmatch.fnmatch(name, glob) or fnmatch.fnmatch(rel_posix, glob)
        for glob in rule.globs
    )
    if not glob_ok:
        return False
    if rule.path_contains:
        lowered = rel_posix.lower()
        return any(fragment in lowered for fragment in rule.path_contains)
    return True


def _make_finding(
    rule: Rule, rel_posix: str, line_no: int, line: str, match: re.Match | None
) -> Finding:
    raw_line = line.rstrip("\n")
    evidence = raw_line.strip()
    if rule.mask and match is not None:
        secret_value = None
        if match.re.groupindex.get("val") is not None:
            secret_value = match.groupdict().get("val")
        evidence = mask_evidence(
            evidence,
            secret_value=secret_value,
            whole_match=None if secret_value else match.group(0),
        )
    return Finding(
        rule_id=rule.id,
        pack=rule.pack,
        severity=rule.severity,
        cwe=rule.cwe,
        path=rel_posix,
        line=line_no,
        message=rule.message,
        remediation=rule.remediation,
        evidence=evidence,
        fingerprint=fingerprint_for(rule.id, rel_posix, match.group(0) if match else evidence, raw_line),
    )


# ---------------------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------------------

_SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def dedupe_findings(findings: list[Finding], rules_by_id: dict[str, Rule]) -> tuple[list[Finding], int]:
    """Collapse duplicate findings.

    Two findings are duplicates when they sit on the same line of the
    same file and belong to the same dedupe group (rules that detect
    the same underlying issue, e.g. the regex SQL rule and the taint
    SQL rule, share a group). The highest-severity finding wins; ties
    keep the first one produced.
    """
    best: dict[tuple[str, int, str], Finding] = {}
    order: list[tuple[str, int, str]] = []
    removed = 0
    for finding in findings:
        rule = rules_by_id.get(finding.rule_id)
        group = rule.dedupe_group if rule else finding.rule_id
        key = (finding.path, finding.line, group)
        if key not in best:
            best[key] = finding
            order.append(key)
            continue
        removed += 1
        if _SEV_RANK[finding.severity] > _SEV_RANK[best[key].severity]:
            best[key] = finding
    return [best[key] for key in order], removed


# ---------------------------------------------------------------------------
# Main scan
# ---------------------------------------------------------------------------

def scan_directory(
    root: str | Path,
    rules: list[Rule] | None = None,
    max_file_size: int = DEFAULT_MAX_FILE_SIZE,
) -> ScanResult:
    rules = rules if rules is not None else ALL_RULES
    root_path = Path(root)
    result = ScanResult(root=str(root_path))

    line_rules = [r for r in rules if r.kind == "line"]
    file_rules = [r for r in rules if r.kind == "missing_pattern"]
    taint_rules = {r.id: r for r in rules if r.kind == "taint"}
    sql_rule = taint_rules.get("code.taint-sql")
    cmd_rule = taint_rules.get("code.taint-command")

    ignore_stack: list[tuple[str, list[str]]] = []
    root_ignore = root_path / ".gitignore"
    if root_ignore.is_file():
        ignore_stack.append(("", _load_ignore_file(root_ignore)))

    for dirpath, dirnames, filenames in os.walk(root_path):
        current = Path(dirpath)
        rel_dir = current.relative_to(root_path).as_posix()
        if rel_dir == ".":
            rel_dir = ""
        # Load a nested .gitignore for this subtree.
        if rel_dir:
            nested = current / ".gitignore"
            if nested.is_file():
                ignore_stack.append((rel_dir, _load_ignore_file(nested)))

        kept_dirs = []
        for dirname in sorted(dirnames):
            rel = f"{rel_dir}/{dirname}" if rel_dir else dirname
            if dirname in SKIP_DIRS:
                continue
            if _is_ignored(rel, ignore_stack, is_dir=True):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            rel = f"{rel_dir}/{filename}" if rel_dir else filename
            if _is_ignored(rel, ignore_stack, is_dir=False):
                continue
            fpath = current / filename
            if fpath.suffix.lower() in BINARY_EXTS or filename.endswith((".min.js", ".map", ".log", ".jsonl")):
                continue
            try:
                size = fpath.stat().st_size
            except OSError as exc:
                result.incomplete.append({"path": rel, "reason": f"could not stat file: {exc.strerror or exc}"})
                continue
            if size > max_file_size:
                result.incomplete.append(
                    {"path": rel, "reason": f"file size {size} exceeds scan cap {max_file_size}; not scanned"}
                )
                continue
            try:
                data = fpath.read_bytes()
            except OSError as exc:
                result.incomplete.append({"path": rel, "reason": f"could not read file: {exc.strerror or exc}"})
                continue
            if b"\x00" in data[:8192]:
                continue  # binary content; skipped silently by design
            text = _decode(data)
            if text is None:
                continue  # undecodable: treated as binary
            result.scanned_files += 1
            _scan_text(rel, text, line_rules, file_rules, sql_rule, cmd_rule, result)

    result.findings, result.deduped_count = dedupe_findings(result.findings, RULES_BY_ID)
    result.findings.sort(key=lambda f: (f.path, f.line, f.rule_id))
    return result


def _scan_text(
    rel: str,
    text: str,
    line_rules: list[Rule],
    file_rules: list[Rule],
    sql_rule: Rule | None,
    cmd_rule: Rule | None,
    result: ScanResult,
) -> None:
    lines = text.splitlines()
    suppressions = _parse_suppressions(lines)

    def is_suppressed(line_no: int, rule_id: str) -> bool:
        entry = suppressions.get(line_no, "absent")
        if entry == "absent":
            return False
        if entry is None:
            return True
        return rule_id in entry  # type: ignore[operator]

    applicable_line = [r for r in line_rules if _rule_applies(r, rel)]
    for idx, line in enumerate(lines, start=1):
        for rule in applicable_line:
            if rule.compiled is None:
                continue
            if rule.compiled_exclude is not None and rule.compiled_exclude.search(line):
                continue
            match = rule.compiled.search(line)
            if match is None:
                continue
            if is_suppressed(idx, rule.id):
                result.suppressed_count += 1
                continue
            result.findings.append(_make_finding(rule, rel, idx, line, match))

    for rule in file_rules:
        if not _rule_applies(rule, rel):
            continue
        if rule.compiled is None or rule.compiled_requires is None:
            continue
        if rule.compiled_requires.search(text) and not rule.compiled.search(text):
            if is_suppressed(1, rule.id):
                result.suppressed_count += 1
                continue
            first_line = lines[0] if lines else ""
            result.findings.append(_make_finding(rule, rel, 1, first_line, None))

    if sql_rule is not None and cmd_rule is not None:
        if _rule_applies(sql_rule, rel):
            result.findings.extend(taint.analyze(rel, lines, sql_rule, cmd_rule, is_suppressed))


# ---------------------------------------------------------------------------
# Baselines
# ---------------------------------------------------------------------------

def write_baseline(findings: list[Finding], path: str | Path) -> None:
    import json

    payload = {
        "tool": "gatepost",
        "version": 1,
        "fingerprints": sorted({f.fingerprint for f in findings}),
    }
    Path(path).write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def load_baseline(path: str | Path) -> set[str]:
    import json

    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    return set(payload.get("fingerprints", []))


def apply_baseline(result: ScanResult, fingerprints: set[str]) -> None:
    kept = []
    for finding in result.findings:
        if finding.fingerprint in fingerprints:
            result.baselined_count += 1
        else:
            kept.append(finding)
    result.findings = kept
