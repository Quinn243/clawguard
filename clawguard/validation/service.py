"""
Validation Service - pluggable command risk assessment engine.

Uses the strategy pattern: register ValidationRule instances to extend risk evaluation.
New rules only need to subclass ValidationRule and register with the service.
"""

import logging
from abc import ABC, abstractmethod
from typing import List, Optional

from ..models import CommandInfo, RiskLevel, ValidationResult

logger = logging.getLogger(__name__)


class ValidationRule(ABC):
    """
    Abstract base class for validation rules.

    All custom rules must subclass this and implement the ``name`` property
    and the ``evaluate`` method.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """@returns Unique identifier for this rule."""
        ...

    @abstractmethod
    def evaluate(self, command_info: CommandInfo) -> Optional[ValidationResult]:
        """
        Evaluate a command for risk.

        @param command_info Command metadata to assess
        @returns A ValidationResult if this rule triggers, otherwise None
        """
        ...


class ValidationService:
    """
    Command validation service.

    Manages a collection of ValidationRule instances, evaluates commands against
    every registered rule, and returns the highest-risk result.
    Supports dynamic rule registration and removal for easy extensibility.
    """

    def __init__(self) -> None:
        self._rules: List[ValidationRule] = []

    @property
    def rules(self) -> List[ValidationRule]:
        """@returns Shallow copy of the currently registered rules."""
        return list(self._rules)

    def register_rule(self, rule: ValidationRule) -> None:
        """
        Register a new validation rule.

        @param rule The rule instance to register
        """
        if any(r.name == rule.name for r in self._rules):
            logger.warning("Rule '%s' already registered, skipping", rule.name)
            return
        self._rules.append(rule)
        logger.info("Registered validation rule: %s", rule.name)

    def unregister_rule(self, rule_name: str) -> bool:
        """
        Remove a validation rule by name.

        @param rule_name Name of the rule to remove
        @returns True if a rule was removed, False otherwise
        """
        before = len(self._rules)
        self._rules = [r for r in self._rules if r.name != rule_name]
        removed = len(self._rules) < before
        if removed:
            logger.info("Unregistered validation rule: %s", rule_name)
        return removed

    def validate(self, command_info: CommandInfo) -> ValidationResult:
        """
        Run all registered rules against a command and return the highest-risk result.

        @param command_info Command metadata to validate
        @returns The ValidationResult with the highest risk level
        """
        highest = ValidationResult(
            risk_level=RiskLevel.LOW,
            description="No specific risk detected",
            rule_name="default",
        )

        for rule in self._rules:
            try:
                result = rule.evaluate(command_info)
                if result and result.risk_level > highest.risk_level:
                    highest = result
            except Exception:
                logger.exception("Error evaluating rule '%s'", rule.name)

        logger.debug(
            "Validated '%s' → %s (%s)",
            command_info.full_command,
            highest.risk_level.label,
            highest.rule_name,
        )
        return highest
