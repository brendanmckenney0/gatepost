"""Rules for AI-agent configuration surfaces.

These checks apply only to files that look like agent configuration,
instruction, hook, or skill files (MCP configs, editor/agent settings,
CLAUDE.md / AGENTS.md style instruction files). Patterns are original
to Gatepost.
"""

from ..models import Rule

_AGENT_PATHS = (
    ".mcp",
    "mcp",
    ".claude",
    ".cursor",
    ".codex",
    ".gemini",
    "settings",
    "hooks",
    "claude.md",
    "agents.md",
    "skills",
)
_MCP_PATHS = (".mcp", "mcp", ".claude", ".cursor", ".codex", "settings")
_AGENT_FILES = ("*.json", "*.toml", "*.md", "*.sh", "*.yaml", "*.yml", "*.txt")

RULES = [
    Rule(
        id="agent.bypass-permissions",
        pack="agent",
        severity="high",
        cwe="CWE-250",
        message="The agent is configured to skip permission prompts, so a single bad instruction can act without review.",
        remediation="Keep per-action approval on for anything that writes files, runs commands, or reaches the network.",
        pattern=r"(?i)(?:bypassPermissions|dangerouslySkipPermissions|skipPermissions|approvalPolicy\s*=\s*\"never\"|\"approval\"\s*:\s*\"never\")",
        globs=_AGENT_FILES,
        path_contains=_AGENT_PATHS,
    ),
    Rule(
        id="agent.mcp-plaintext-secret",
        pack="agent",
        severity="critical",
        cwe="CWE-798",
        message="An MCP/agent config file contains a plaintext credential value.",
        remediation="Reference secrets through environment variables or a secrets manager instead of writing values into config files that get committed and shared.",
        pattern=r'(?i)"(?:api[_-]?key|access[_-]?token|auth[_-]?token|secret|password|authorization)"\s*:\s*"(?P<val>[A-Za-z0-9_\-.]{12,})"',
        exclude_pattern=r"(?i)(example|placeholder|your[_-]|\bxxx+\b|\$\{|env\.|<[^>]*>)",
        globs=("*.json", "*.toml"),
        path_contains=_MCP_PATHS,
        mask=True,
    ),
    Rule(
        id="agent.mcp-unpinned",
        pack="agent",
        severity="medium",
        cwe="CWE-829",
        message="An MCP server is launched with npx/uvx and no pinned version appears on the line, so whatever is published latest will run.",
        remediation="Pin an exact version (for example package@1.2.3) and review updates deliberately.",
        pattern=r"(?i)\b(?:npx|uvx)\b",
        exclude_pattern=r"@[0-9]",
        globs=("*.json", "*.toml", "*.md", "*.yaml", "*.yml"),
        path_contains=_MCP_PATHS,
    ),
    Rule(
        id="agent.remote-script-shell",
        pack="agent",
        severity="high",
        cwe="CWE-494",
        message="A remote script is downloaded and piped straight into a shell.",
        remediation="Download the script, inspect it, pin or vendor it, and run the local copy; never pipe the network into a shell.",
        pattern=r"(?:curl|wget)\s+[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b",
        globs=_AGENT_FILES,
        path_contains=_AGENT_PATHS,
    ),
    Rule(
        id="agent.sensitive-file-access",
        pack="agent",
        severity="high",
        cwe="CWE-200",
        message="An agent config, hook, or instruction references credential material such as SSH or cloud keys.",
        remediation="Remove the reference. Agents should never read private keys or cloud credential files; scope access to the project instead.",
        pattern=r"(?:~|\$HOME)/\.(?:ssh|aws|gnupg|kube)\b|\.ssh/(?:id_[a-z0-9_]+|config)\b",
        globs=_AGENT_FILES,
        path_contains=_AGENT_PATHS,
    ),
    Rule(
        id="agent.hidden-unicode",
        pack="agent",
        severity="medium",
        cwe="CWE-1427",
        message="The file contains invisible or bidirectional-control Unicode characters, a common way to hide instructions from reviewers.",
        remediation="Remove the invisible characters and re-check the visible text; treat unexplained hidden text in agent instructions as hostile.",
        pattern="[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069]",
        globs=("*.md", "*.json", "*.toml", "*.txt", "*.yaml", "*.yml"),
        path_contains=_AGENT_PATHS,
    ),
    Rule(
        id="agent.unrestricted-shell",
        pack="agent",
        severity="high",
        cwe="CWE-250",
        message="The agent is granted unrestricted shell access (for example Bash(*) or shell: unrestricted).",
        remediation="Allow-list specific commands the agent needs instead of granting wildcard shell access.",
        pattern=r"(?i)(?:Bash\(\*\)|Shell\(\*\)|\"shell\"\s*:\s*\"unrestricted\"|unrestrictedShell\s*[:=]\s*true)",
        globs=_AGENT_FILES,
        path_contains=_AGENT_PATHS,
    ),
]
