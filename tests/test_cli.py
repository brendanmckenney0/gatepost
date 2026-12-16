"""CLI behaviour: exit codes and machine-readable output."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from gatepost.cli import main

FIXTURES = Path(__file__).parent / "fixtures"


def run_cli(argv):
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        code = main(argv)
    return code, buffer.getvalue()


class ExitCodeTests(unittest.TestCase):
    def test_clean_tree_exits_zero(self):
        code, _ = run_cli([str(FIXTURES / "clean")])
        self.assertEqual(code, 0)

    def test_vulnerable_tree_exits_one(self):
        code, _ = run_cli([str(FIXTURES / "vulnerable")])
        self.assertEqual(code, 1)

    def test_incomplete_scan_exits_two(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "big.py").write_text("x = '" + "a" * 500 + "'\n", encoding="utf-8")
            code, out = run_cli([tmp, "--max-file-size", "64"])
            self.assertEqual(code, 2)
            self.assertIn("SCAN INCOMPLETE", out)


class OutputFormatTests(unittest.TestCase):
    def test_json_output_shape(self):
        code, out = run_cli([str(FIXTURES / "vulnerable"), "--format", "json"])
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["tool"], "gatepost")
        self.assertIn("incomplete", payload)
        self.assertGreater(len(payload["findings"]), 0)
        for finding in payload["findings"]:
            self.assertNotIn("AKIAIOSFODNN7EXAMPLE", finding["evidence"])

    def test_sarif_output_shape(self):
        code, out = run_cli([str(FIXTURES / "vulnerable"), "--format", "sarif"])
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["version"], "2.1.0")
        run = payload["runs"][0]
        self.assertEqual(run["tool"]["driver"]["name"], "Gatepost")
        self.assertGreater(len(run["results"]), 0)

    def test_list_rules(self):
        code, out = run_cli(["--list-rules"])
        self.assertEqual(code, 0)
        self.assertIn("secret.aws-access-key", out)


if __name__ == "__main__":
    unittest.main()
