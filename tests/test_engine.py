"""Engine behaviour: walker, gitignore, suppression, dedupe, baselines,
masking, and fixture-tree scans."""

import tempfile
import unittest
from pathlib import Path

from gatepost.engine import (
    apply_baseline,
    dedupe_findings,
    load_baseline,
    scan_directory,
    write_baseline,
)
from gatepost.models import Finding
from gatepost.rules import RULES_BY_ID

from .helpers import rule_ids, scan_snippet, scan_tree

FIXTURES = Path(__file__).parent / "fixtures"


class WalkerTests(unittest.TestCase):
    def test_skips_vendor_and_credential_dirs(self):
        result = scan_tree(
            {
                "app.py": "x = 1\n",
                "node_modules/lib/bad.py": "eval(x)\n",
                ".ssh/keys.py": "eval(x)\n",
                "vendor/pkg/bad.py": "eval(x)\n",
            }
        )
        self.assertEqual(result.scanned_files, 1)
        self.assertEqual(result.findings, [])

    def test_binary_content_is_skipped(self):
        result = scan_tree({"data.py": b"eval(x)\x00\x01\x02"})
        self.assertEqual(result.scanned_files, 0)
        self.assertEqual(result.findings, [])

    def test_oversized_file_is_reported_incomplete(self):
        result = scan_tree({"big.py": "x = '" + "a" * 500 + "'\n"}, max_file_size=64)
        self.assertEqual(result.scanned_files, 0)
        self.assertEqual(len(result.incomplete), 1)
        self.assertEqual(result.incomplete[0]["path"], "big.py")

    def test_gitignore_patterns_are_respected(self):
        result = scan_tree(
            {
                ".gitignore": "ignored.py\nnotes/\n",
                "app.py": "x = 1\n",
                "ignored.py": "eval(x)\n",
                "notes/secret.py": "eval(x)\n",
            }
        )
        self.assertEqual(result.findings, [])
        self.assertEqual(result.scanned_files, 2)  # .gitignore + app.py


class SuppressionTests(unittest.TestCase):
    def test_scoped_suppression_on_previous_line(self):
        result = scan_snippet("app.py", "# gatepost:ignore code.eval-exec\neval(x)\n")
        self.assertNotIn("code.eval-exec", rule_ids(result))
        self.assertEqual(result.suppressed_count, 1)

    def test_unscoped_suppression(self):
        result = scan_snippet("app.py", "eval(x)  # gatepost:ignore\n")
        self.assertNotIn("code.eval-exec", rule_ids(result))

    def test_wrong_rule_id_does_not_suppress(self):
        result = scan_snippet("app.py", "eval(x)  # gatepost:ignore code.weak-hash\n")
        self.assertIn("code.eval-exec", rule_ids(result))

    def test_unknown_rule_id_does_not_suppress(self):
        result = scan_snippet("app.py", "# gatepost:ignore code.not-a-rule\neval(x)\n")
        self.assertIn("code.eval-exec", rule_ids(result))


class MaskingTests(unittest.TestCase):
    def test_secret_evidence_is_masked(self):
        result = scan_snippet("notes.txt", "deploy key: AKIAIOSFODNN7EXAMPLE\n")
        findings = [f for f in result.findings if f.rule_id == "secret.aws-access-key"]
        self.assertEqual(len(findings), 1)
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", findings[0].evidence)
        self.assertIn("AK***LE", findings[0].evidence)


class DedupeTests(unittest.TestCase):
    def _finding(self, rule_id, line, severity):
        return Finding(
            rule_id=rule_id, pack="code", severity=severity, cwe="CWE-89",
            path="app.py", line=line, message="m", remediation="r",
            evidence="e", fingerprint=f"fp-{rule_id}-{line}",
        )

    def test_same_group_same_line_collapses(self):
        findings = [
            self._finding("code.sql-string-build", 3, "high"),
            self._finding("code.taint-sql", 3, "high"),
            self._finding("code.taint-sql", 9, "high"),
        ]
        kept, removed = dedupe_findings(findings, RULES_BY_ID)
        self.assertEqual(removed, 1)
        self.assertEqual(len(kept), 2)


class BaselineTests(unittest.TestCase):
    def test_baseline_survives_line_moves(self):
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "app.py"
            target.write_text("eval(x)\n", encoding="utf-8")
            first = scan_directory(tmp)
            self.assertEqual(len(first.findings), 1)
            baseline_path = Path(tmp) / "baseline.json"
            write_baseline(first.findings, baseline_path)

            # Move the finding down by adding comment lines above it.
            target.write_text("# one\n# two\n# three\neval(x)\n", encoding="utf-8")
            second = scan_directory(tmp)
            self.assertEqual(len(second.findings), 1)
            self.assertEqual(second.findings[0].line, 4)
            apply_baseline(second, load_baseline(baseline_path))
            self.assertEqual(second.findings, [])
            self.assertEqual(second.baselined_count, 1)


class FixtureTreeTests(unittest.TestCase):
    def test_vulnerable_fixture_tree_is_flagged_broadly(self):
        result = scan_directory(FIXTURES / "vulnerable")
        ids = rule_ids(result)
        expected = {
            "secret.aws-access-key",
            "secret.private-key",
            "secret.env-committed-value",
            "secret.public-env-prefix",
            "code.sql-string-build",
            "code.taint-sql",
            "code.taint-command",
            "code.eval-exec",
            "code.weak-hash",
            "code.unsafe-deserialization",
            "code.tls-verify-disabled",
            "code.xss-raw-html",
            "code.insecure-random",
            "agent.bypass-permissions",
            "agent.mcp-plaintext-secret",
            "agent.mcp-unpinned",
            "agent.remote-script-shell",
            "agent.sensitive-file-access",
            "agent.unrestricted-shell",
            "config.docker-unpinned-image",
            "config.docker-secret-env",
            "config.docker-no-nonroot-user",
            "config.gha-unpinned-action",
            "config.gha-script-injection",
            "config.gha-pull-request-target",
            "config.privileged-or-socket",
            "config.tf-open-ingress",
        }
        missing = expected - ids
        self.assertEqual(missing, set(), f"expected rules did not fire: {missing}")
        self.assertEqual(result.incomplete, [])

    def test_clean_fixture_tree_has_no_findings(self):
        result = scan_directory(FIXTURES / "clean")
        self.assertEqual(result.findings, [], f"unexpected findings: {result.findings}")
        self.assertEqual(result.incomplete, [])


if __name__ == "__main__":
    unittest.main()
