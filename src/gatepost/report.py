"""Reporters: human text, JSON, and SARIF 2.1.0."""

from __future__ import annotations

import json
from collections import Counter

from . import __version__
from .engine import ScanResult
from .models import SEVERITY_ORDER
from .rules import ALL_RULES

_SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def _counts(result: ScanResult) -> dict[str, int]:
    counter = Counter(f.severity for f in result.findings)
    return {sev: counter.get(sev, 0) for sev in ("critical", "high", "medium", "low")}


def render_text(result: ScanResult) -> str:
    counts = _counts(result)
    out: list[str] = []
    out.append(f"Gatepost scan of {result.root}")
    out.append(f"Scanned {result.scanned_files} files.")
    out.append("")
    if result.findings:
        current_path = None
        for finding in result.findings:
            if finding.path != current_path:
                current_path = finding.path
                out.append(finding.path)
            out.append(
                f"  {finding.line:>5}  [{finding.severity.upper():8}] {finding.rule_id} ({finding.cwe})"
            )
            out.append(f"         {finding.message}")
            out.append(f"         evidence: {finding.evidence}")
            out.append(f"         fix: {finding.remediation}")
        out.append("")
    summary = ", ".join(f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low"))
    out.append(f"Findings: {len(result.findings)} ({summary})")
    if result.deduped_count:
        out.append(f"Duplicates collapsed: {result.deduped_count}")
    if result.suppressed_count:
        out.append(f"Suppressed by inline gatepost:ignore: {result.suppressed_count}")
    if result.baselined_count:
        out.append(f"Suppressed by baseline: {result.baselined_count}")
    if result.incomplete:
        out.append("")
        out.append("SCAN INCOMPLETE - the following were not fully checked:")
        for item in result.incomplete:
            out.append(f"  {item['path']}: {item['reason']}")
    elif not result.findings:
        out.append("No problems found.")
    return "\n".join(out) + "\n"


def render_json(result: ScanResult) -> str:
    payload = {
        "tool": "gatepost",
        "version": __version__,
        "root": result.root,
        "scanned_files": result.scanned_files,
        "counts": _counts(result),
        "findings": [f.to_dict() for f in result.findings],
        "incomplete": result.incomplete,
        "suppressed": result.suppressed_count,
        "deduped": result.deduped_count,
        "baselined": result.baselined_count,
    }
    return json.dumps(payload, indent=2) + "\n"


def render_sarif(result: ScanResult) -> str:
    rules = []
    for rule in ALL_RULES:
        rules.append(
            {
                "id": rule.id,
                "name": rule.id,
                "shortDescription": {"text": rule.message},
                "fullDescription": {"text": rule.message},
                "help": {"text": rule.remediation},
                "properties": {"tags": [rule.pack, rule.cwe]},
            }
        )
    results = []
    for finding in result.findings:
        results.append(
            {
                "ruleId": finding.rule_id,
                "level": _SARIF_LEVEL[finding.severity],
                "message": {"text": f"{finding.message} Fix: {finding.remediation}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": finding.path},
                            "region": {
                                "startLine": finding.line,
                                "snippet": {"text": finding.evidence},
                            },
                        }
                    }
                ],
                "partialFingerprints": {"gatepost/v1": finding.fingerprint},
            }
        )
    payload = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "Gatepost",
                        "version": __version__,
                        "informationUri": "https://github.com/brendanmckenney0/gatepost",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(payload, indent=2) + "\n"


def highest_severity_at_or_above(result: ScanResult, threshold: str) -> bool:
    floor = SEVERITY_ORDER[threshold]
    return any(SEVERITY_ORDER[f.severity] >= floor for f in result.findings)
