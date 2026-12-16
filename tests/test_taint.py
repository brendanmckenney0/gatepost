"""Tests for the intra-file taint heuristic."""

import unittest

from .helpers import rule_ids, scan_snippet


class TaintPythonTests(unittest.TestCase):
    def test_multiline_sql_flow_is_flagged(self):
        code = (
            "def lookup(cursor, request):\n"
            "    name = request.args.get('name')\n"
            "    query = \"SELECT * FROM users WHERE name = '\" + name + \"'\"\n"
            "    cursor.execute(query)\n"
        )
        result = scan_snippet("app.py", code)
        taint = [f for f in result.findings if f.rule_id == "code.taint-sql"]
        self.assertEqual(len(taint), 1)
        self.assertEqual(taint[0].line, 4)

    def test_multiline_command_flow_is_flagged(self):
        code = (
            "def ping(request):\n"
            "    host = request.args.get('host')\n"
            "    cmd = 'ping -c1 ' + host\n"
            "    os.system(cmd)\n"
        )
        result = scan_snippet("app.py", code)
        self.assertIn("code.taint-command", rule_ids(result))

    def test_parameterized_query_is_not_flagged(self):
        code = (
            "def lookup(cursor, request):\n"
            "    name = request.args.get('name')\n"
            "    cursor.execute('SELECT * FROM users WHERE name = ?', (name,))\n"
        )
        result = scan_snippet("app.py", code)
        self.assertNotIn("code.taint-sql", rule_ids(result))

    def test_argv_array_call_is_not_flagged(self):
        code = (
            "def ping(request):\n"
            "    host = request.args.get('host')\n"
            "    subprocess.run(['ping', '-c1', host])\n"
        )
        result = scan_snippet("app.py", code)
        self.assertNotIn("code.taint-command", rule_ids(result))

    def test_clean_reassignment_clears_taint(self):
        code = (
            "def lookup(cursor, request):\n"
            "    name = request.args.get('name')\n"
            "    name = 'fixed-value'\n"
            "    cursor.execute(name)\n"
        )
        result = scan_snippet("app.py", code)
        self.assertNotIn("code.taint-sql", rule_ids(result))


class TaintJavaScriptTests(unittest.TestCase):
    def test_multiline_sql_flow_is_flagged(self):
        code = (
            "function search(db, req) {\n"
            "  const term = req.query.term;\n"
            "  const q = \"SELECT * FROM items WHERE name = '\" + term + \"'\";\n"
            "  db.query(q);\n"
            "}\n"
        )
        result = scan_snippet("app.js", code)
        self.assertIn("code.taint-sql", rule_ids(result))

    def test_placeholder_query_is_not_flagged(self):
        code = (
            "function search(db, req) {\n"
            "  const term = req.query.term;\n"
            "  db.query('SELECT * FROM items WHERE name = ?', [term]);\n"
            "}\n"
        )
        result = scan_snippet("app.js", code)
        self.assertNotIn("code.taint-sql", rule_ids(result))


if __name__ == "__main__":
    unittest.main()
