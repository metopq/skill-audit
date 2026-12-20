"""skill-audit: Offline zero-dependency security linter for AI coding agent skills, rules, hooks, and MCP configs."""
from skill_audit.core import (
    audit_file,
    audit_directory,
    compute_trust_score,
    to_markdown,
    to_sarif,
)

__version__ = "1.0.0"
__all__ = [
    "audit_file",
    "audit_directory",
    "compute_trust_score",
    "to_markdown",
    "to_sarif",
]
