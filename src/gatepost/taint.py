"""A deliberately small intra-file taint heuristic for Python and JS/TS.

What it does:
  - Recognizes a handful of common input sources (web request objects,
    argv, interactive input, browser prompt).
  - Tracks simple assignments line by line. If the right-hand side
    mentions a source or an already-tainted variable, the assigned
    variable becomes tainted; a clean reassignment clears it.
  - Flags SQL and command execution calls whose arguments mention a
    source or a tainted variable, even when the string was built on an
    earlier line (the case pure line regexes miss).

What it does not do: cross-function or cross-file flow, aliasing,
object properties, sanitizer awareness, or control-flow analysis.
A variable that passes through any function call keeps its taint,
which is conservative and can over-report; a sanitizer that returns a
new value under a *different* variable name will correctly clear it.
See docs/DESIGN.md for the full limits.
"""

from __future__ import annotations

import re

from .models import Finding, Rule, fingerprint_for

_PY_SOURCES = re.compile(
    r"(?:request\.(?:args|form|values|json|data|cookies|headers|GET|POST)"
    r"|\binput\s*\(|sys\.argv|os\.environ\.get|environ\[)"
)
_JS_SOURCES = re.compile(
    r"(?:req\.(?:query|body|params|headers|cookies)|process\.argv|\bprompt\s*\()"
)

_PY_ASSIGN = re.compile(r"^\s*([A-Za-z_]\w*)\s*=(?!=)\s*(.+)$")
_JS_ASSIGN = re.compile(r"^\s*(?:var|let|const)?\s*([A-Za-z_]\w*)\s*=(?!=)\s*(.+)$")

_PY_SQL_SINKS = re.compile(r"(?:\.execute(?:many)?|execute)\s*\((.*)\)")
_PY_CMD_SINKS = re.compile(r"(?:os\.system|subprocess\.\w+|\beval|\bexec)\s*\((.*)\)")
_JS_SQL_SINKS = re.compile(r"\.query\s*\((.*)\)")
_JS_CMD_SINKS = re.compile(r"(?:\bexecSync|\bexec|\bspawn)\s*\((.*)\)")


def _strip_strings(expr: str) -> str:
    """Remove string-literal contents from an expression.

    Taint lives in code, not in literal text: a variable named `name`
    must not be treated as used just because a SQL string contains
    the column `name`. Interpolation segments ({...} in f-strings and
    template literals) are kept, because those really do splice a
    variable into the string.
    """
    out: list[str] = []
    i = 0
    while i < len(expr):
        ch = expr[i]
        if ch in "\"'`":
            quote = ch
            i += 1
            while i < len(expr) and expr[i] != quote:
                if expr[i] == "{":
                    end = expr.find("}", i)
                    if end == -1:
                        i = len(expr)
                        break
                    out.append(expr[i:end + 1])
                    i = end + 1
                else:
                    i += 1
            i += 1  # closing quote
            out.append('""')
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def _expr_tainted(expr: str, tainted: set[str], sources: re.Pattern) -> bool:
    code_only = _strip_strings(expr)
    if sources.search(code_only):
        return True
    return any(re.search(rf"\b{re.escape(name)}\b", code_only) for name in tainted)


def _first_arg(args: str) -> str:
    """Return the first top-level argument of a call's argument text.

    Sinks are judged on their first argument only: for SQL calls that
    is the statement text (a tainted value bound as a *parameter* in a
    later argument is the safe pattern, not a finding), and for
    command calls it is the command string or argv array.
    """
    depth = 0
    quote: str | None = None
    for i, ch in enumerate(args):
        if quote:
            if ch == quote:
                quote = None
            continue
        if ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            return args[:i]
    return args


def analyze(
    rel_path: str,
    lines: list[str],
    sql_rule: Rule,
    cmd_rule: Rule,
    is_suppressed,
) -> list[Finding]:
    """Run the taint pass over one file.

    `is_suppressed(line_number, rule_id)` is supplied by the engine so
    inline suppressions apply to taint findings too.
    """
    is_python = rel_path.endswith(".py")
    sources = _PY_SOURCES if is_python else _JS_SOURCES
    assign_re = _PY_ASSIGN if is_python else _JS_ASSIGN
    sql_sinks = _PY_SQL_SINKS if is_python else _JS_SQL_SINKS
    cmd_sinks = _PY_CMD_SINKS if is_python else _JS_CMD_SINKS

    tainted: set[str] = set()
    findings: list[Finding] = []

    def emit(rule: Rule, line_no: int, line: str) -> None:
        if is_suppressed(line_no, rule.id):
            return
        evidence = line.strip()
        findings.append(
            Finding(
                rule_id=rule.id,
                pack=rule.pack,
                severity=rule.severity,
                cwe=rule.cwe,
                path=rel_path,
                line=line_no,
                message=rule.message,
                remediation=rule.remediation,
                evidence=evidence[:160],
                fingerprint=fingerprint_for(rule.id, rel_path, evidence, line),
            )
        )

    for idx, line in enumerate(lines, start=1):
        for sink_re, rule in ((sql_sinks, sql_rule), (cmd_sinks, cmd_rule)):
            for match in sink_re.finditer(line):
                first = _first_arg(match.group(1))
                if rule is cmd_rule and first.lstrip().startswith("["):
                    # argv-array call without a shell: the safe pattern.
                    continue
                if _expr_tainted(first, tainted, sources):
                    emit(rule, idx, line)
                    break
        assign = assign_re.match(line)
        if assign:
            name, expr = assign.group(1), assign.group(2)
            if _expr_tainted(expr, tainted, sources):
                tainted.add(name)
            else:
                tainted.discard(name)
    return findings
