"""Built-in validation rule collection."""

from .default_rules import (
    DestructiveCommandRule,
    PrivilegeEscalationRule,
    NetworkExfiltrationRule,
    FileSystemModificationRule,
    ScriptExecutionRule,
)

__all__ = [
    "DestructiveCommandRule",
    "PrivilegeEscalationRule",
    "NetworkExfiltrationRule",
    "FileSystemModificationRule",
    "ScriptExecutionRule",
]
