"""Code-pattern rules for Python, JavaScript/TypeScript, and C#.

Patterns are original to Gatepost. They are deliberately line-oriented
and conservative; the companion taint pass in gatepost.taint covers the
multi-line cases these patterns cannot see.
"""

from ..models import Rule

_WEB_CODE = ("*.py", "*.js", "*.jsx", "*.ts", "*.tsx", "*.cs", "*.java")

RULES = [
    Rule(
        id="code.sql-string-build",
        pack="code",
        severity="high",
        cwe="CWE-89",
        message="A SQL statement appears to be built by string concatenation, formatting, or interpolation.",
        remediation="Use parameterized queries (placeholders plus a parameter list) so input can never change the query structure.",
        pattern=(
            r"(?i)(?:\.execute(?:many)?\s*\(|\.query\s*\(|CommandText\s*=|new\s+SqlCommand\s*\()"
            r"[^\n]*(?:[\"']\s*\+|\+\s*[\"']|%\s*\(|\.format\s*\(|\$\{|f[\"'])"
            r"|[\"']\s*(?:SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b[^\"']*[\"']\s*\+"
        ),
        globs=_WEB_CODE,
        group="sql-injection",
    ),
    Rule(
        id="code.command-built-string",
        pack="code",
        severity="high",
        cwe="CWE-78",
        message="A shell command appears to be built by string concatenation, formatting, or interpolation.",
        remediation="Pass commands as an argument array without a shell, and validate any user-influenced argument.",
        pattern=(
            r"(?i)(?:os\.system|subprocess\.(?:run|call|Popen|check_output|check_call)"
            r"|\bexecSync|\bexec\s*\(|Process\.Start|Runtime\.getRuntime\(\)\.exec)"
            r"[^\n]*(?:[\"']\s*\+|\+\s*[\"']|%\s*\(|\.format\s*\(|\$\{|f[\"'])"
        ),
        globs=_WEB_CODE,
        group="command-injection",
    ),
    Rule(
        id="code.eval-exec",
        pack="code",
        severity="high",
        cwe="CWE-95",
        message="eval/exec evaluates a string as code; if any part of it is influenced by input, that is remote code execution.",
        remediation="Replace eval/exec with a parser, a lookup table, or a restricted interpreter designed for the data format.",
        pattern=r"\b(?:eval|exec)\s*\(",
        globs=("*.py", "*.js", "*.jsx", "*.ts", "*.tsx"),
    ),
    Rule(
        id="code.xss-raw-html",
        pack="code",
        severity="medium",
        cwe="CWE-79",
        message="Raw HTML is written into the page (innerHTML, document.write, dangerouslySetInnerHTML, or v-html).",
        remediation="Prefer textContent and framework-escaped rendering; if HTML is required, sanitize it with a vetted sanitizer first.",
        pattern=r"(?:\.innerHTML\s*=|\.outerHTML\s*=|dangerouslySetInnerHTML|document\.write\s*\(|\bv-html\b)",
        globs=("*.js", "*.jsx", "*.ts", "*.tsx", "*.html", "*.vue"),
    ),
    Rule(
        id="code.tls-verify-disabled",
        pack="code",
        severity="medium",
        cwe="CWE-295",
        message="TLS certificate verification is disabled, so the connection can be intercepted without detection.",
        remediation="Keep certificate verification on and fix the underlying certificate or trust-store problem instead.",
        pattern=(
            r"(?i)(?:verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true"
            r"|ssl\._create_unverified_context|CERT_NONE|DangerousAcceptAnyServerCertificate)"
        ),
        globs=_WEB_CODE + ("*.go",),
    ),
    Rule(
        id="code.weak-hash",
        pack="code",
        severity="medium",
        cwe="CWE-328",
        message="MD5 or SHA-1 is used; both are broken for security purposes such as password storage or integrity of untrusted data.",
        remediation="Use SHA-256 or stronger for integrity, and a password KDF (bcrypt, scrypt, Argon2) for passwords.",
        pattern=(
            r"(?i)(?:hashlib\.(?:md5|sha1)\b|\bmd5\s*\(|\bsha1\s*\(|createHash\(\s*[\"'](?:md5|sha1)[\"']"
            r"|MD5\.Create\(\)|SHA1\.Create\(\)|MessageDigest\.getInstance\(\s*\"(?:MD5|SHA-1)\")"
        ),
        exclude_pattern=r"usedforsecurity\s*=\s*False",
        globs=_WEB_CODE,
    ),
    Rule(
        id="code.jwt-unverified",
        pack="code",
        severity="high",
        cwe="CWE-347",
        message="A JWT appears to be decoded without signature verification, or with the 'none' algorithm.",
        remediation="Always verify the signature with the expected key and an explicit allow-list of algorithms.",
        pattern=r"(?i)(?:jwt\.decode\b[^\n]*verify(?:_signature)?\W{0,3}False|(?:alg|algorithms?)\W{0,4}\[?\s*[\"']none[\"'])",
        globs=("*.py", "*.js", "*.jsx", "*.ts", "*.tsx", "*.cs"),
    ),
    Rule(
        id="code.insecure-random",
        pack="code",
        severity="medium",
        cwe="CWE-338",
        message="A token-like value appears to be generated with a non-cryptographic random generator.",
        remediation="Use a CSPRNG: secrets module in Python, crypto.randomBytes / crypto.randomUUID in Node, RandomNumberGenerator in .NET.",
        pattern=(
            r"(?i)^(?=.*(?:Math\.random\s*\(|random\.(?:random|randint|choice)\s*\(|\brand\s*\(\s*\)))"
            r"(?=.*(?:token|secret|password|session|otp|reset|api[_-]?key)).*$"
        ),
        globs=("*.py", "*.js", "*.jsx", "*.ts", "*.tsx"),
    ),
    Rule(
        id="code.debug-enabled",
        pack="code",
        severity="medium",
        cwe="CWE-489",
        message="Debug mode appears to be enabled; framework debuggers leak internals and can allow code execution.",
        remediation="Drive debug mode from an environment variable that defaults to off, and never enable it in production.",
        pattern=r"(?i)(?:app\.run\s*\([^\n]*debug\s*=\s*True|\bDEBUG\s*=\s*True\b|FLASK_DEBUG\s*=\s*1\b|\"debug\"\s*:\s*true)",
        globs=("*.py", "*.js", "*.ts", "*.json", "*.env", ".env.*"),
    ),
    Rule(
        id="code.unsafe-deserialization",
        pack="code",
        severity="high",
        cwe="CWE-502",
        message="A serializer that can construct arbitrary objects is used (pickle, yaml.load, BinaryFormatter, PHP unserialize).",
        remediation="Use data-only formats (JSON) for untrusted input, or yaml.safe_load; never deserialize attacker-controlled bytes with object serializers.",
        pattern=r"(?:pickle\.loads?\s*\(|yaml\.load\s*\(|BinaryFormatter|ObjectInputStream\s*\(|unserialize\s*\()",
        exclude_pattern=r"SafeLoader",
        globs=("*.py", "*.cs", "*.java", "*.php"),
    ),
    Rule(
        id="code.taint-sql",
        pack="code",
        severity="high",
        cwe="CWE-89",
        message="Input-derived data flows into a SQL execution call within this file (taint heuristic).",
        remediation="Use parameterized queries so input-derived values are bound as data, never concatenated into SQL text.",
        kind="taint",
        globs=("*.py", "*.js", "*.jsx", "*.ts", "*.tsx"),
        group="sql-injection",
    ),
    Rule(
        id="code.taint-command",
        pack="code",
        severity="high",
        cwe="CWE-78",
        message="Input-derived data flows into a command execution call within this file (taint heuristic).",
        remediation="Avoid the shell: pass an argument array, and allow-list any input-derived argument values.",
        kind="taint",
        globs=("*.py", "*.js", "*.jsx", "*.ts", "*.tsx"),
        group="command-injection",
    ),
]
