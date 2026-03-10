"""
Command Origin Judge - determines if a command originated from the OpenClaw process tree.

Walks the parent process chain to detect whether any ancestor process
belongs to OpenClaw, thereby identifying AI-initiated commands.
"""

import logging
from typing import List, Optional

import psutil

logger = logging.getLogger(__name__)

OPENCLAW_IDENTIFIERS = [
    "openclaw",
    "open-claw",
    "open_claw",
]


class OriginJudge:
    """
    Determines whether a process originated from the OpenClaw process tree.

    Traverses the process ancestry chain upward, checking each ancestor
    against known OpenClaw process identifiers.
    """

    def __init__(
        self,
        identifiers: Optional[List[str]] = None,
        max_depth: int = 10,
    ) -> None:
        """
        @param identifiers List of OpenClaw process identifier keywords (defaults to built-in list)
        @param max_depth Maximum depth to traverse up the process tree
        """
        self._identifiers = [
            kw.lower() for kw in (identifiers or OPENCLAW_IDENTIFIERS)
        ]
        self._max_depth = max_depth

    def _is_openclaw_process(self, proc: psutil.Process) -> bool:
        """
        Check whether a single process matches OpenClaw identifiers.

        @param proc psutil Process object
        @returns True if the process matches an OpenClaw identifier
        """
        try:
            name = proc.name().lower()
            cmdline = " ".join(proc.cmdline()).lower()

            for identifier in self._identifiers:
                if identifier in name or identifier in cmdline:
                    return True
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pass

        return False

    def is_from_openclaw(self, pid: int) -> bool:
        """
        Determine if a process (by PID) originated from the OpenClaw process tree.

        @param pid Process ID to check
        @returns True if this process or any of its ancestors belongs to OpenClaw
        """
        try:
            proc = psutil.Process(pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return False

        depth = 0
        current = proc

        while current and depth < self._max_depth:
            if self._is_openclaw_process(current):
                logger.info(
                    "PID %d traced to OpenClaw ancestor: PID %d (%s)",
                    pid,
                    current.pid,
                    current.name(),
                )
                return True

            try:
                parent = current.parent()
                if parent is None or parent.pid == current.pid:
                    break
                current = parent
                depth += 1
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                break

        return False

    def get_openclaw_ancestor(self, pid: int) -> Optional[psutil.Process]:
        """
        Retrieve the OpenClaw ancestor process from the process tree.

        @param pid Process ID to check
        @returns The OpenClaw ancestor Process object, or None if not found
        """
        try:
            proc = psutil.Process(pid)
        except (psutil.NoSuchProcess, psutil.AccessDenied):
            return None

        depth = 0
        current = proc

        while current and depth < self._max_depth:
            if self._is_openclaw_process(current):
                return current

            try:
                parent = current.parent()
                if parent is None or parent.pid == current.pid:
                    break
                current = parent
                depth += 1
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                break

        return None
