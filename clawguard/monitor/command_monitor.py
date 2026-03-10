"""
Command Monitor - continuously watches for new process/command execution events.

Uses psutil polling to detect newly spawned processes. When a command from
OpenClaw is found, it is sent to the Validation Service for risk assessment
and may trigger the approval workflow based on the configured threshold.
"""

import logging
import os
import signal
import threading
import time
from typing import Callable, Optional, Set

import psutil

from ..judge.origin_judge import OriginJudge
from ..models import CommandInfo, RiskLevel, ValidationResult
from ..validation.service import ValidationService

logger = logging.getLogger(__name__)


class CommandMonitor:
    """
    Background command monitor.

    Continuously scans for new processes in a daemon thread, evaluates
    commands originating from OpenClaw, and supports process suspension
    for user approval before allowing execution to continue.
    """

    def __init__(
        self,
        validation_service: ValidationService,
        origin_judge: OriginJudge,
        poll_interval: float = 0.5,
    ) -> None:
        """
        @param validation_service Validation service instance for risk assessment
        @param origin_judge Origin judge for determining command source
        @param poll_interval Process scan interval in seconds
        """
        self._validation_service = validation_service
        self._origin_judge = origin_judge
        self._poll_interval = poll_interval

        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._seen_pids: Set[int] = set()
        self._approval_threshold = RiskLevel.HIGH
        self._lock = threading.Lock()

        self._on_command_detected: Optional[
            Callable[[CommandInfo, ValidationResult], None]
        ] = None
        self._on_approval_needed: Optional[
            Callable[[CommandInfo, ValidationResult], bool]
        ] = None

    @property
    def is_running(self) -> bool:
        """@returns Whether the monitor is currently active."""
        return self._running

    @property
    def approval_threshold(self) -> RiskLevel:
        """@returns Current approval threshold level."""
        return self._approval_threshold

    @approval_threshold.setter
    def approval_threshold(self, level: RiskLevel) -> None:
        """@param level New approval threshold level."""
        self._approval_threshold = level
        logger.info("Approval threshold set to: %s", level.label)

    def set_on_command_detected(
        self, callback: Callable[[CommandInfo, ValidationResult], None]
    ) -> None:
        """
        Set the callback fired each time an OpenClaw command is detected.

        @param callback Function receiving CommandInfo and ValidationResult
        """
        self._on_command_detected = callback

    def set_on_approval_needed(
        self, callback: Callable[[CommandInfo, ValidationResult], bool]
    ) -> None:
        """
        Set the callback fired when a command's risk meets the approval threshold.

        @param callback Function returning True to approve or False to reject
        """
        self._on_approval_needed = callback

    def start(self) -> None:
        """Start the background monitoring loop."""
        if self._running:
            return

        self._running = True
        self._seen_pids = {p.pid for p in psutil.process_iter()}
        self._thread = threading.Thread(target=self._monitor_loop, daemon=True)
        self._thread.start()
        logger.info("Command monitor started")

    def stop(self) -> None:
        """Stop the background monitoring loop."""
        self._running = False
        if self._thread:
            self._thread.join(timeout=2.0)
            self._thread = None
        logger.info("Command monitor stopped")

    def _monitor_loop(self) -> None:
        """Background polling loop."""
        while self._running:
            try:
                self._scan_new_processes()
            except Exception:
                logger.exception("Error in monitor loop")
            time.sleep(self._poll_interval)

    def _scan_new_processes(self) -> None:
        """Scan the process table and handle any newly spawned processes."""
        current_pids: Set[int] = set()

        for proc in psutil.process_iter(["pid", "name", "cmdline", "ppid"]):
            try:
                pid = proc.info["pid"]
                current_pids.add(pid)

                if pid in self._seen_pids:
                    continue

                self._handle_new_process(proc)
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        with self._lock:
            self._seen_pids = current_pids

    def _handle_new_process(self, proc: psutil.Process) -> None:
        """
        Process a newly discovered process entry.

        @param proc psutil Process object
        """
        try:
            pid = proc.pid
            name = proc.name()
            cmdline = proc.cmdline()
            ppid = proc.ppid()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return

        if not cmdline:
            return

        if not self._origin_judge.is_from_openclaw(pid):
            return

        parent_name = None
        try:
            parent = psutil.Process(ppid)
            parent_name = parent.name()
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            pass

        command_info = CommandInfo(
            pid=pid,
            command=cmdline[0] if cmdline else name,
            args=cmdline[1:] if len(cmdline) > 1 else [],
            parent_pid=ppid,
            parent_name=parent_name,
            from_openclaw=True,
        )

        result = self._validation_service.validate(command_info)
        logger.info(
            "OpenClaw command detected: '%s' → %s",
            command_info.full_command,
            result.risk_level.label,
        )

        if self._on_command_detected:
            self._on_command_detected(command_info, result)

        if result.risk_level >= self._approval_threshold:
            self._request_approval(command_info, result)

    def _request_approval(
        self, command_info: CommandInfo, result: ValidationResult
    ) -> None:
        """
        Suspend the process and request user approval before allowing it to proceed.

        @param command_info Command metadata
        @param result Validation result
        """
        pid = command_info.pid

        suspended = self._suspend_process(pid)
        if not suspended:
            logger.warning("Could not suspend PID %d for approval", pid)

        approved = True
        if self._on_approval_needed:
            try:
                approved = self._on_approval_needed(command_info, result)
            except Exception:
                logger.exception("Error in approval callback")
                approved = False

        if approved:
            logger.info("Command approved: '%s' (PID %d)", command_info.full_command, pid)
            if suspended:
                self._resume_process(pid)
        else:
            logger.warning(
                "Command rejected: '%s' (PID %d)", command_info.full_command, pid
            )
            self._kill_process(pid)

    @staticmethod
    def _suspend_process(pid: int) -> bool:
        """
        @param pid Process ID to suspend
        @returns True if the process was successfully suspended
        """
        try:
            os.kill(pid, signal.SIGSTOP)
            return True
        except (ProcessLookupError, PermissionError):
            return False

    @staticmethod
    def _resume_process(pid: int) -> bool:
        """
        @param pid Process ID to resume
        @returns True if the process was successfully resumed
        """
        try:
            os.kill(pid, signal.SIGCONT)
            return True
        except (ProcessLookupError, PermissionError):
            return False

    @staticmethod
    def _kill_process(pid: int) -> bool:
        """
        @param pid Process ID to terminate
        @returns True if the process was successfully terminated
        """
        try:
            os.kill(pid, signal.SIGTERM)
            return True
        except (ProcessLookupError, PermissionError):
            return False
