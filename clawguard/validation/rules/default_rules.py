"""
Built-in default validation rules.

Each rule detects a specific category of command risk patterns
and can be independently enabled or disabled.
"""

import re
from typing import Optional

from ...models import CommandInfo, RiskLevel, ValidationResult
from ..service import ValidationRule


class DestructiveCommandRule(ValidationRule):
    """Detects destructive commands (rm -rf, mkfs, dd, disk formatting, etc.)."""

    CRITICAL_PATTERNS = [
        (r"\brm\s+.*-[^\s]*r[^\s]*f", "Recursive force delete"),
        (r"\brm\s+.*-[^\s]*f[^\s]*r", "Recursive force delete"),
        (r"\brm\s+-rf\s+/\s*$", "Attempting to delete root filesystem"),
        (r"\bmkfs\b", "Filesystem formatting"),
        (r"\bdd\s+.*of=/dev/", "Direct disk write via dd"),
        (r">\s*/dev/sd[a-z]", "Redirecting output to raw disk device"),
        (r"\b:(){ :\|:& };:", "Fork bomb"),
    ]

    HIGH_PATTERNS = [
        (r"\brm\s+-rf\b", "Recursive force delete"),
        (r"\brm\s+.*--no-preserve-root", "Delete with no-preserve-root flag"),
        (r"\bshred\b", "Secure file erasure"),
        (r"\bwipefs\b", "Wiping filesystem signatures"),
    ]

    @property
    def name(self) -> str:
        return "destructive_command"

    def evaluate(self, command_info: CommandInfo) -> Optional[ValidationResult]:
        """@param command_info Command metadata to evaluate"""
        cmd = command_info.full_command

        for pattern, desc in self.CRITICAL_PATTERNS:
            if re.search(pattern, cmd):
                return ValidationResult(
                    risk_level=RiskLevel.CRITICAL,
                    description=f"Destructive operation: {desc}",
                    rule_name=self.name,
                )

        for pattern, desc in self.HIGH_PATTERNS:
            if re.search(pattern, cmd):
                return ValidationResult(
                    risk_level=RiskLevel.HIGH,
                    description=f"Destructive operation: {desc}",
                    rule_name=self.name,
                )

        return None


class PrivilegeEscalationRule(ValidationRule):
    """Detects privilege escalation commands (sudo, chmod 777, chown root, etc.)."""

    @property
    def name(self) -> str:
        return "privilege_escalation"

    def evaluate(self, command_info: CommandInfo) -> Optional[ValidationResult]:
        """@param command_info Command metadata to evaluate"""
        cmd = command_info.full_command

        if re.search(r"\bsudo\s+su\b", cmd):
            return ValidationResult(
                risk_level=RiskLevel.CRITICAL,
                description="Switching to root user via sudo su",
                rule_name=self.name,
            )

        if re.search(r"\bchmod\s+777\b", cmd):
            return ValidationResult(
                risk_level=RiskLevel.HIGH,
                description="Setting world-writable permissions (chmod 777)",
                rule_name=self.name,
            )

        if re.search(r"\bchmod\s+[0-7]*[2367][0-7]*\s", cmd):
            return ValidationResult(
                risk_level=RiskLevel.MEDIUM,
                description="Modifying file permissions",
                rule_name=self.name,
            )

        if re.search(r"\bchown\s+root\b", cmd):
            return ValidationResult(
                risk_level=RiskLevel.HIGH,
                description="Changing file ownership to root",
                rule_name=self.name,
            )

        if re.search(r"\bsudo\b", cmd):
            return ValidationResult(
                risk_level=RiskLevel.MEDIUM,
                description="Command executed with elevated privileges (sudo)",
                rule_name=self.name,
            )

        return None


class NetworkExfiltrationRule(ValidationRule):
    """Detects potential data exfiltration commands (curl POST, scp, rsync to remote, etc.)."""

    @property
    def name(self) -> str:
        return "network_exfiltration"

    def evaluate(self, command_info: CommandInfo) -> Optional[ValidationResult]:
        """@param command_info Command metadata to evaluate"""
        cmd = command_info.full_command

        if re.search(r"\bcurl\s+.*-[^\s]*d\b", cmd) or re.search(
            r"\bcurl\s+.*--data", cmd
        ):
            return ValidationResult(
                risk_level=RiskLevel.HIGH,
                description="Sending data via curl POST request",
                rule_name=self.name,
            )

        if re.search(r"\bscp\b.*@.*:", cmd):
            return ValidationResult(
                risk_level=RiskLevel.HIGH,
                description="Copying files to remote host via scp",
                rule_name=self.name,
            )

        if re.search(r"\brsync\b.*@.*:", cmd):
            return ValidationResult(
                risk_level=RiskLevel.MEDIUM,
                description="Syncing files to remote host via rsync",
                rule_name=self.name,
            )

        if re.search(r"\bnc\s+", cmd) or re.search(r"\bncat\s+", cmd):
            return ValidationResult(
                risk_level=RiskLevel.HIGH,
                description="Network connection via netcat",
                rule_name=self.name,
            )

        if re.search(r"\bwget\b", cmd) or re.search(r"\bcurl\b", cmd):
            return ValidationResult(
                risk_level=RiskLevel.LOW,
                description="Network download command",
                rule_name=self.name,
            )

        return None


class FileSystemModificationRule(ValidationRule):
    """Detects filesystem modification operations (writing to system files, config changes, etc.)."""

    SENSITIVE_PATHS = [
        "/etc/passwd",
        "/etc/shadow",
        "/etc/sudoers",
        "/etc/hosts",
        "/etc/ssh/",
        "/etc/crontab",
        "~/.ssh/",
        "~/.bashrc",
        "~/.zshrc",
        "~/.profile",
    ]

    @property
    def name(self) -> str:
        return "filesystem_modification"

    def evaluate(self, command_info: CommandInfo) -> Optional[ValidationResult]:
        """@param command_info Command metadata to evaluate"""
        cmd = command_info.full_command

        for path in self.SENSITIVE_PATHS:
            if path in cmd and re.search(
                r"\b(tee|sed|awk|echo\s+.*>>?|vi|vim|nano|cat\s+.*>)\b", cmd
            ):
                return ValidationResult(
                    risk_level=RiskLevel.CRITICAL,
                    description=f"Modifying sensitive system file: {path}",
                    rule_name=self.name,
                )

        if re.search(r"\bcrontab\s+-[er]", cmd):
            return ValidationResult(
                risk_level=RiskLevel.HIGH,
                description="Modifying cron jobs",
                rule_name=self.name,
            )

        if re.search(r"\bmv\b", cmd) or re.search(r"\bcp\b", cmd):
            return ValidationResult(
                risk_level=RiskLevel.LOW,
                description="File move/copy operation",
                rule_name=self.name,
            )

        return None


class ScriptExecutionRule(ValidationRule):
    """Detects download-and-execute patterns (curl | bash, eval, etc.)."""

    @property
    def name(self) -> str:
        return "script_execution"

    def evaluate(self, command_info: CommandInfo) -> Optional[ValidationResult]:
        """@param command_info Command metadata to evaluate"""
        cmd = command_info.full_command

        if re.search(r"\b(curl|wget)\b.*\|\s*(ba)?sh", cmd):
            return ValidationResult(
                risk_level=RiskLevel.CRITICAL,
                description="Downloading and executing remote script (pipe to shell)",
                rule_name=self.name,
            )

        if re.search(r"\beval\b", cmd):
            return ValidationResult(
                risk_level=RiskLevel.HIGH,
                description="Dynamic code execution via eval",
                rule_name=self.name,
            )

        if re.search(r"\bpython[23]?\s+-c\b", cmd) or re.search(
            r"\bperl\s+-e\b", cmd
        ):
            return ValidationResult(
                risk_level=RiskLevel.MEDIUM,
                description="Inline script execution",
                rule_name=self.name,
            )

        return None
