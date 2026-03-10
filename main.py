"""
ClawGuard entry point - initializes all four core modules and starts the application.

Module bootstrap order:
1. Validation Service + default rule registration
2. Origin Judge initialization
3. Command Monitor initialization and callback binding
4. UI Layer launch
"""

import logging
import sys

from clawguard.judge.origin_judge import OriginJudge
from clawguard.models import CommandInfo, RiskLevel, ValidationResult
from clawguard.monitor.command_monitor import CommandMonitor
from clawguard.ui.app import ClawGuardApp
from clawguard.validation.rules import (
    DestructiveCommandRule,
    FileSystemModificationRule,
    NetworkExfiltrationRule,
    PrivilegeEscalationRule,
    ScriptExecutionRule,
)
from clawguard.validation.service import ValidationService

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(name)s] %(levelname)s: %(message)s",
    datefmt="%H:%M:%S",
    stream=sys.stdout,
)
logger = logging.getLogger("clawguard")


def main() -> None:
    """Application main entry point."""

    # --- 1. Validation Service ---
    validation_service = ValidationService()
    validation_service.register_rule(DestructiveCommandRule())
    validation_service.register_rule(PrivilegeEscalationRule())
    validation_service.register_rule(NetworkExfiltrationRule())
    validation_service.register_rule(FileSystemModificationRule())
    validation_service.register_rule(ScriptExecutionRule())
    logger.info(
        "Validation service ready with %d rules", len(validation_service.rules)
    )

    # --- 2. Origin Judge ---
    origin_judge = OriginJudge()

    # --- 3. Command Monitor ---
    monitor = CommandMonitor(
        validation_service=validation_service,
        origin_judge=origin_judge,
        poll_interval=0.5,
    )

    # --- 4. UI Layer ---
    app = ClawGuardApp()

    def on_toggle(active: bool) -> None:
        """@param active Whether monitoring is being turned on"""
        if active:
            monitor.start()
            logger.info("Monitoring started")
        else:
            monitor.stop()
            logger.info("Monitoring stopped")

    def on_threshold_change(level: RiskLevel) -> None:
        """@param level New approval threshold"""
        monitor.approval_threshold = level

    def on_command_detected(
        cmd_info: CommandInfo, result: ValidationResult
    ) -> None:
        """@param cmd_info Command metadata @param result Validation result"""
        tag = result.risk_level.name.lower()
        msg = f"[{result.risk_level.label}] {cmd_info.full_command}"
        app.post_log(msg, tag)

    def on_approval_needed(
        cmd_info: CommandInfo, result: ValidationResult
    ) -> bool:
        """@param cmd_info Command metadata @param result Validation result @returns Approval decision"""
        app.post_log(f"\u23f8 Awaiting approval: {cmd_info.full_command}", "critical")
        approved = app.request_approval(cmd_info, result)
        status = "\u2713 Approved" if approved else "\u2717 Rejected"
        tag = "low" if approved else "critical"
        app.post_log(f"{status}: {cmd_info.full_command}", tag)
        return approved

    app.set_on_toggle(on_toggle)
    app.set_on_threshold_change(on_threshold_change)
    monitor.set_on_command_detected(on_command_detected)
    monitor.set_on_approval_needed(on_approval_needed)

    logger.info("ClawGuard starting")
    app.run()

    monitor.stop()
    logger.info("ClawGuard exited")


if __name__ == "__main__":
    main()
