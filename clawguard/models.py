"""Data models for risk levels, command metadata, and validation results."""

from enum import IntEnum
from dataclasses import dataclass, field
from typing import List, Optional


class RiskLevel(IntEnum):
    """Command risk level. Higher value indicates greater risk."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def from_string(cls, value: str) -> "RiskLevel":
        """
        @param value Case-insensitive risk level string
        @returns Corresponding RiskLevel enum member
        @raises ValueError If the string does not match any risk level
        """
        mapping = {
            "low": cls.LOW,
            "medium": cls.MEDIUM,
            "high": cls.HIGH,
            "critical": cls.CRITICAL,
        }
        normalized = value.strip().lower()
        if normalized not in mapping:
            raise ValueError(f"Unknown risk level: {value}")
        return mapping[normalized]

    @property
    def label(self) -> str:
        """@returns Human-readable display label for this risk level."""
        return self.name.capitalize()

    @property
    def color(self) -> str:
        """@returns Hex color code associated with this risk level for UI rendering."""
        colors = {
            RiskLevel.LOW: "#4CAF50",
            RiskLevel.MEDIUM: "#FF9800",
            RiskLevel.HIGH: "#F44336",
            RiskLevel.CRITICAL: "#9C27B0",
        }
        return colors[self]


@dataclass
class CommandInfo:
    """
    Captured command metadata.

    @param pid Process ID
    @param command Executable name or path
    @param args Command-line argument list
    @param parent_pid Parent process ID
    @param parent_name Parent process name
    @param from_openclaw Whether this command originated from the OpenClaw process tree
    """

    pid: int
    command: str
    args: List[str] = field(default_factory=list)
    parent_pid: Optional[int] = None
    parent_name: Optional[str] = None
    from_openclaw: bool = False

    @property
    def full_command(self) -> str:
        """@returns Full command string (executable + arguments)."""
        parts = [self.command] + self.args
        return " ".join(parts)


@dataclass
class ValidationResult:
    """
    Command validation outcome.

    @param risk_level Assessed risk level
    @param description Human-readable risk description
    @param rule_name Name of the rule that produced this result
    """

    risk_level: RiskLevel
    description: str
    rule_name: str
