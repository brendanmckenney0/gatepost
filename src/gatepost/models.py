"""Core data model for Gatepost: rules, findings, severities, fingerprints."""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}
SEVERITIES = tuple(SEVERITY_ORDER)


def severity_at_least(severity: str, threshold: str) -> bool:
    return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[threshold]


@dataclass
class Rule:
    """One detection rule.

    kind:
      - "line": `pattern` is searched on each line of matching files.
      - "missing_pattern": fires once per file when `requires_pattern`
        matches the file but `pattern` does not appear anywhere in it.
      - "taint": produced by the intra-file taint pass, not by regex.
    """

    id: str
    pack: str
    severity: str
    cwe: str
    message: str
    remediation: str
    pattern: str | None = None
    globs: tuple[str, ...] = ("*",)
    exclude_pattern: str | None = None
    path_contains: tuple[str, ...] = ()
    kind: str = "line"
    requires_pattern: str | None = None
    mask: bool = False
    group: str | None = None
    _compiled: re.Pattern | None = field(default=None, repr=False, compare=False)
    _compiled_exclude: re.Pattern | None = field(default=None, repr=False, compare=False)
    _compiled_requires: re.Pattern | None = field(default=None, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.pattern is not None:
            self._compiled = re.compile(self.pattern)
        if self.exclude_pattern is not None:
            self._compiled_exclude = re.compile(self.exclude_pattern)
        if self.requires_pattern is not None:
            self._compiled_requires = re.compile(self.requires_pattern)

    @property
    def compiled(self) -> re.Pattern | None:
        return self._compiled

    @property
    def compiled_exclude(self) -> re.Pattern | None:
        return self._compiled_exclude

    @property
    def compiled_requires(self) -> re.Pattern | None:
        return self._compiled_requires

    @property
    def dedupe_group(self) -> str:
        return self.group or self.id


def normalize_text(text: str) -> str:
    """Collapse whitespace and case so harmless reformatting keeps identity."""
    return re.sub(r"\s+", " ", text.strip().lower())


def fingerprint_for(rule_id: str, rel_path: str, evidence: str, line_text: str) -> str:
    """Stable fingerprint for a finding.

    Built from the rule id, the file path, and normalized matched
    evidence plus the normalized text of the line it was found on.
    The line *number* is deliberately excluded, so a finding keeps its
    fingerprint when unrelated lines are added or removed above it.
    Editing the flagged line itself changes the fingerprint; that is a
    documented limitation (see docs/DESIGN.md).
    """
    basis = f"{rule_id}::{rel_path}::{normalize_text(evidence)}::{normalize_text(line_text)}"
    return hashlib.sha256(basis.encode("utf-8")).hexdigest()


def mask_token(token: str) -> str:
    if len(token) <= 4:
        return "****"
    return f"{token[:2]}***{token[-2:]}"


def mask_evidence(text: str, secret_value: str | None = None, whole_match: str | None = None) -> str:
    """Return display-safe evidence with secret material masked.

    If the rule captured the secret in a named group, mask that value
    wherever it appears. Otherwise mask the whole match (used for
    token-format rules where the match *is* the secret).
    """
    out = text
    if secret_value:
        out = out.replace(secret_value, mask_token(secret_value))
    elif whole_match:
        out = out.replace(whole_match, mask_token(whole_match))
    return out[:160]


@dataclass
class Finding:
    rule_id: str
    pack: str
    severity: str
    cwe: str
    path: str  # path relative to scan root, POSIX style
    line: int  # 1-based
    message: str
    remediation: str
    evidence: str  # display-safe (already masked for secret rules)
    fingerprint: str

    def to_dict(self) -> dict:
        return {
            "rule_id": self.rule_id,
            "pack": self.pack,
            "severity": self.severity,
            "cwe": self.cwe,
            "path": self.path,
            "line": self.line,
            "message": self.message,
            "remediation": self.remediation,
            "evidence": self.evidence,
            "fingerprint": self.fingerprint,
        }
