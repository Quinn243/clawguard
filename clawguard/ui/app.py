"""
ClawGuard UI Layer - tkinter-based desktop interface.

Provides the power toggle, risk threshold selector, activity log,
system tray minimization, and approval dialog.
"""

import logging
import queue
import threading
import tkinter as tk
from tkinter import messagebox, ttk
from typing import List, Optional

from PIL import Image, ImageDraw

from ..models import CommandInfo, RiskLevel, ValidationResult

logger = logging.getLogger(__name__)

WINDOW_WIDTH = 340
WINDOW_HEIGHT = 420
BG_COLOR = "#1E1E2E"
FG_COLOR = "#CDD6F4"
ACCENT_COLOR = "#89B4FA"
SURFACE_COLOR = "#313244"
RED_COLOR = "#F38BA8"
GREEN_COLOR = "#A6E3A1"


def _create_tray_icon(color: str = "#89B4FA") -> Image.Image:
    """
    Programmatically generate a system tray icon.

    @param color Primary icon color as a hex string
    @returns PIL Image suitable for use as a tray icon
    """
    size = 64
    img = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    draw = ImageDraw.Draw(img)

    r, g, b = int(color[1:3], 16), int(color[3:5], 16), int(color[5:7], 16)
    draw.rounded_rectangle([4, 4, 60, 60], radius=12, fill=(r, g, b, 230))

    draw.polygon([(22, 18), (22, 46), (44, 32)], fill=(255, 255, 255, 220))

    return img


class ClawGuardApp:
    """
    Main ClawGuard application UI.

    Integrates a tkinter window with a system tray icon, power toggle,
    risk-threshold selector, live activity log, and modal approval dialogs.
    """

    def __init__(self) -> None:
        self._root = tk.Tk()
        self._root.title("ClawGuard")
        self._root.geometry(f"{WINDOW_WIDTH}x{WINDOW_HEIGHT}")
        self._root.resizable(False, False)
        self._root.configure(bg=BG_COLOR)

        self._is_active = False
        self._threshold = RiskLevel.HIGH
        self._tray_icon = None

        self._on_toggle_callback: Optional[callable] = None
        self._on_threshold_change_callback: Optional[callable] = None

        self._event_queue: queue.Queue = queue.Queue()
        self._log_entries: List[str] = []

        self._build_ui()
        self._root.protocol("WM_DELETE_WINDOW", self._on_close)
        self._poll_events()

    def _build_ui(self) -> None:
        """Construct all UI widgets."""
        style = ttk.Style()
        style.theme_use("clam")

        style.configure("Title.TLabel", background=BG_COLOR, foreground=ACCENT_COLOR,
                         font=("SF Pro Display", 22, "bold"))
        style.configure("Sub.TLabel", background=BG_COLOR, foreground=FG_COLOR,
                         font=("SF Pro Display", 11))
        style.configure("Status.TLabel", background=BG_COLOR, foreground=FG_COLOR,
                         font=("SF Pro Display", 12))
        style.configure("Card.TFrame", background=SURFACE_COLOR)

        main_frame = tk.Frame(self._root, bg=BG_COLOR, padx=24, pady=16)
        main_frame.pack(fill="both", expand=True)

        title_label = ttk.Label(main_frame, text="\U0001f6e1  ClawGuard", style="Title.TLabel")
        title_label.pack(pady=(8, 2))

        subtitle = ttk.Label(main_frame, text="OpenClaw Command Security Monitor",
                              style="Sub.TLabel")
        subtitle.pack(pady=(0, 16))

        # --- Power toggle ---
        toggle_frame = tk.Frame(main_frame, bg=SURFACE_COLOR, padx=16, pady=14,
                                 highlightbackground="#45475A", highlightthickness=1)
        toggle_frame.pack(fill="x", pady=(0, 12))

        toggle_left = tk.Frame(toggle_frame, bg=SURFACE_COLOR)
        toggle_left.pack(side="left")

        self._status_dot = tk.Canvas(toggle_left, width=12, height=12,
                                      bg=SURFACE_COLOR, highlightthickness=0)
        self._status_dot.pack(side="left", padx=(0, 8))
        self._status_dot.create_oval(2, 2, 10, 10, fill=RED_COLOR, outline="")

        self._status_label = tk.Label(toggle_left, text="Protection OFF",
                                       bg=SURFACE_COLOR, fg=RED_COLOR,
                                       font=("SF Pro Display", 12, "bold"))
        self._status_label.pack(side="left")

        self._toggle_btn = tk.Button(
            toggle_frame,
            text="Turn ON",
            bg=GREEN_COLOR,
            fg="#1E1E2E",
            font=("SF Pro Display", 11, "bold"),
            relief="flat",
            padx=16,
            pady=4,
            cursor="hand2",
            command=self._on_toggle,
        )
        self._toggle_btn.pack(side="right")

        # --- Approval threshold ---
        threshold_frame = tk.Frame(main_frame, bg=SURFACE_COLOR, padx=16, pady=14,
                                    highlightbackground="#45475A", highlightthickness=1)
        threshold_frame.pack(fill="x", pady=(0, 12))

        threshold_label = tk.Label(threshold_frame, text="Approval Required At:",
                                    bg=SURFACE_COLOR, fg=FG_COLOR,
                                    font=("SF Pro Display", 11))
        threshold_label.pack(anchor="w")

        tk.Frame(threshold_frame, bg=SURFACE_COLOR, height=6).pack()

        self._threshold_var = tk.StringVar(value=self._threshold.label)
        threshold_combo = ttk.Combobox(
            threshold_frame,
            textvariable=self._threshold_var,
            values=["Low", "Medium", "High", "Critical"],
            state="readonly",
            font=("SF Pro Display", 11),
            width=12,
        )
        threshold_combo.pack(anchor="w")
        threshold_combo.bind("<<ComboboxSelected>>", self._on_threshold_change)

        hint = tk.Label(
            threshold_frame,
            text="Commands at or above this level require approval",
            bg=SURFACE_COLOR,
            fg="#6C7086",
            font=("SF Pro Display", 9),
        )
        hint.pack(anchor="w", pady=(4, 0))

        # --- Activity log ---
        log_frame = tk.Frame(main_frame, bg=SURFACE_COLOR, padx=12, pady=10,
                              highlightbackground="#45475A", highlightthickness=1)
        log_frame.pack(fill="both", expand=True, pady=(0, 8))

        log_title = tk.Label(log_frame, text="Activity Log", bg=SURFACE_COLOR,
                              fg=FG_COLOR, font=("SF Pro Display", 10, "bold"))
        log_title.pack(anchor="w")

        self._log_text = tk.Text(
            log_frame,
            bg="#181825",
            fg="#A6ADC8",
            font=("SF Mono", 9),
            height=6,
            wrap="word",
            relief="flat",
            state="disabled",
            cursor="arrow",
        )
        self._log_text.pack(fill="both", expand=True, pady=(4, 0))
        self._log_text.tag_configure("low", foreground=GREEN_COLOR)
        self._log_text.tag_configure("medium", foreground="#FF9800")
        self._log_text.tag_configure("high", foreground="#F44336")
        self._log_text.tag_configure("critical", foreground="#9C27B0")
        self._log_text.tag_configure("info", foreground="#6C7086")

        # --- Minimize button ---
        minimize_btn = tk.Button(
            main_frame,
            text="Minimize to Tray",
            bg=SURFACE_COLOR,
            fg="#6C7086",
            font=("SF Pro Display", 10),
            relief="flat",
            cursor="hand2",
            command=self._minimize_to_tray,
        )
        minimize_btn.pack(pady=(0, 0))

    def _on_toggle(self) -> None:
        """Handle power toggle button click."""
        self._is_active = not self._is_active
        self._update_toggle_ui()

        if self._on_toggle_callback:
            self._on_toggle_callback(self._is_active)

        state_text = "ON" if self._is_active else "OFF"
        self._append_log(f"Protection turned {state_text}", "info")

    def _update_toggle_ui(self) -> None:
        """Sync toggle button visuals with the current active state."""
        if self._is_active:
            self._status_dot.delete("all")
            self._status_dot.create_oval(2, 2, 10, 10, fill=GREEN_COLOR, outline="")
            self._status_label.configure(text="Protection ON", fg=GREEN_COLOR)
            self._toggle_btn.configure(text="Turn OFF", bg=RED_COLOR)
        else:
            self._status_dot.delete("all")
            self._status_dot.create_oval(2, 2, 10, 10, fill=RED_COLOR, outline="")
            self._status_label.configure(text="Protection OFF", fg=RED_COLOR)
            self._toggle_btn.configure(text="Turn ON", bg=GREEN_COLOR)

    def _on_threshold_change(self, _event: tk.Event) -> None:
        """Handle approval threshold dropdown change."""
        value = self._threshold_var.get()
        self._threshold = RiskLevel.from_string(value)

        if self._on_threshold_change_callback:
            self._on_threshold_change_callback(self._threshold)

        self._append_log(f"Approval threshold \u2192 {self._threshold.label}", "info")

    def _minimize_to_tray(self) -> None:
        """Withdraw the window and show the system tray icon."""
        self._root.withdraw()
        self._show_tray_icon()

    def _show_tray_icon(self) -> None:
        """Create and display the system tray icon with a context menu."""
        try:
            import pystray

            icon_image = _create_tray_icon()
            menu = pystray.Menu(
                pystray.MenuItem("Show", self._restore_from_tray, default=True),
                pystray.MenuItem("Quit", self._quit_app),
            )
            self._tray_icon = pystray.Icon("ClawGuard", icon_image, "ClawGuard", menu)
            threading.Thread(target=self._tray_icon.run, daemon=True).start()
        except ImportError:
            logger.warning("pystray not available, cannot minimize to tray")
            self._root.deiconify()

    def _restore_from_tray(self, *_args) -> None:
        """Restore the main window from the system tray."""
        if self._tray_icon:
            self._tray_icon.stop()
            self._tray_icon = None
        self._root.after(0, self._root.deiconify)

    def _quit_app(self, *_args) -> None:
        """Fully exit the application."""
        if self._tray_icon:
            self._tray_icon.stop()
            self._tray_icon = None
        self._root.after(0, self._root.destroy)

    def _on_close(self) -> None:
        """Window close handler - minimizes to tray instead of quitting."""
        self._minimize_to_tray()

    def _append_log(self, message: str, tag: str = "info") -> None:
        """
        Append an entry to the activity log widget.

        @param message Log message text
        @param tag Display style tag (determines text color)
        """
        self._log_text.configure(state="normal")
        self._log_text.insert("end", f"\u2022 {message}\n", tag)
        self._log_text.see("end")
        self._log_text.configure(state="disabled")

    def _poll_events(self) -> None:
        """Poll the event queue and dispatch UI updates on the main thread."""
        while not self._event_queue.empty():
            try:
                event_type, data = self._event_queue.get_nowait()
                if event_type == "log":
                    msg, tag = data
                    self._append_log(msg, tag)
                elif event_type == "approval":
                    cmd_info, result, response_event, response_container = data
                    approved = self._show_approval_dialog(cmd_info, result)
                    response_container.append(approved)
                    response_event.set()
            except queue.Empty:
                break
        self._root.after(100, self._poll_events)

    def post_log(self, message: str, tag: str = "info") -> None:
        """
        Thread-safe log posting (enqueues for main-thread dispatch).

        @param message Log message text
        @param tag Display style tag
        """
        self._event_queue.put(("log", (message, tag)))

    def request_approval(
        self, command_info: CommandInfo, result: ValidationResult
    ) -> bool:
        """
        Thread-safe approval request. Blocks the calling thread until the user responds.

        @param command_info Command metadata
        @param result Validation result
        @returns True if the user approved, False if rejected
        """
        response_event = threading.Event()
        response_container: List[bool] = []
        self._event_queue.put(
            ("approval", (command_info, result, response_event, response_container))
        )
        response_event.wait(timeout=60)
        return response_container[0] if response_container else False

    def _show_approval_dialog(
        self, command_info: CommandInfo, result: ValidationResult
    ) -> bool:
        """
        Display a modal approval dialog.

        @param command_info Command metadata
        @param result Validation result
        @returns True if the user approved, False if rejected
        """
        risk_label = result.risk_level.label.upper()
        msg = (
            f"\u26a0\ufe0f  Risk Level: {risk_label}\n\n"
            f"Command:\n  {command_info.full_command}\n\n"
            f"Risk:\n  {result.description}\n\n"
            f"Rule: {result.rule_name}\n"
            f"PID: {command_info.pid}\n\n"
            "Allow this command to proceed?"
        )
        return messagebox.askyesno("ClawGuard \u2014 Approval Required", msg)

    def set_on_toggle(self, callback: callable) -> None:
        """
        @param callback Callback fired when the toggle state changes, receives a bool
        """
        self._on_toggle_callback = callback

    def set_on_threshold_change(self, callback: callable) -> None:
        """
        @param callback Callback fired when the threshold changes, receives a RiskLevel
        """
        self._on_threshold_change_callback = callback

    def run(self) -> None:
        """Start the tkinter main event loop."""
        self._center_window()
        self._append_log("ClawGuard initialized", "info")
        self._root.mainloop()

    def _center_window(self) -> None:
        """Center the window on screen."""
        self._root.update_idletasks()
        x = (self._root.winfo_screenwidth() - WINDOW_WIDTH) // 2
        y = (self._root.winfo_screenheight() - WINDOW_HEIGHT) // 2
        self._root.geometry(f"{WINDOW_WIDTH}x{WINDOW_HEIGHT}+{x}+{y}")
