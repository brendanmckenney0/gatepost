"""Shared helpers: scan a snippet of text as if it were a file on disk."""

from __future__ import annotations

import tempfile
from pathlib import Path

from gatepost.engine import scan_directory


def scan_snippet(relpath: str, content: str):
    """Write `content` to `relpath` inside a temp dir and scan it."""
    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / relpath
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        return scan_directory(tmp)


def scan_tree(files: dict[str, str], **kwargs):
    """Write a dict of {relpath: content} into a temp dir and scan it."""
    with tempfile.TemporaryDirectory() as tmp:
        for relpath, content in files.items():
            target = Path(tmp) / relpath
            target.parent.mkdir(parents=True, exist_ok=True)
            if isinstance(content, bytes):
                target.write_bytes(content)
            else:
                target.write_text(content, encoding="utf-8")
        return scan_directory(tmp, **kwargs)


def rule_ids(result) -> set[str]:
    return {f.rule_id for f in result.findings}
