<p align="center">
  <!-- Replace with your actual banner image -->
  <img src="assets/banner.png" alt="ClawGuard Banner" width="800" />
</p>

<h1 align="center">ClawGuard</h1>

<p align="center">
  <strong>Real-time command security monitor for AI-powered development tools.</strong>
</p>

<p align="center">
  <a href="#features">Features</a> &bull;
  <a href="#how-it-works">How It Works</a> &bull;
  <a href="#quick-start">Quick Start</a> &bull;
  <a href="#architecture">Architecture</a> &bull;
  <a href="#extending-rules">Extending Rules</a> &bull;
  <a href="#contributing">Contributing</a> &bull;
  <a href="#license">License</a>
</p>

<p align="center">
  <img src="https://img.shields.io/badge/python-3.6%2B-blue?style=flat-square&logo=python&logoColor=white" alt="Python 3.6+" />
  <img src="https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey?style=flat-square" alt="Platform" />
  <img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="License" />
  <img src="https://img.shields.io/github/stars/Quinn243/clawguard?style=flat-square" alt="Stars" />
</p>

---

## The Problem

AI coding assistants like OpenClaw can execute shell commands on your machine — from harmless `ls` to catastrophic `rm -rf /`. **You need a security layer between AI intent and OS execution.**

## The Solution

**ClawGuard** sits between your AI tools and the operating system, intercepting commands in real time, assessing their risk, and requiring your explicit approval before anything dangerous runs.

---

## Features

| Feature | Description |
|---|---|
| **One-Click Protection** | Simple ON/OFF toggle to enable or disable monitoring |
| **Risk Assessment Engine** | Every command is analyzed and assigned a risk level: `Low`, `Medium`, `High`, or `Critical` |
| **Configurable Approval Threshold** | Choose which risk level requires your manual approval |
| **Process Suspension** | Risky commands are frozen (`SIGSTOP`) until you approve or reject them |
| **OpenClaw Origin Detection** | Only monitors commands that originate from the OpenClaw process tree |
| **System Tray Mode** | Minimize to a tray icon — always watching, never in the way |
| **Pluggable Rule System** | Add custom validation rules without modifying core code |
| **Live Activity Log** | Color-coded real-time log of all detected commands and decisions |

---

## How It Works

```
 OpenClaw executes a command
           │
           ▼
 ┌─────────────────────┐
 │   Command Monitor   │ ← Polls for new processes (psutil)
 └────────┬────────────┘
          │
          ▼
 ┌─────────────────────┐
 │  Origin Judge       │ ← Walks the process tree to verify OpenClaw ancestry
 └────────┬────────────┘
          │
          ▼
 ┌─────────────────────┐
 │  Validation Service  │ ← Runs all registered rules, returns highest risk
 └────────┬────────────┘
          │
          ├── Risk < Threshold  →  ✅ Allow (logged)
          │
          └── Risk ≥ Threshold  →  ⏸ Suspend process (SIGSTOP)
                                        │
                                        ▼
                                  ┌──────────┐
                                  │ Approval  │ ← Modal dialog on your screen
                                  │  Dialog   │
                                  └────┬─────┘
                                       │
                              ┌────────┴────────┐
                              │                 │
                          Approve           Reject
                          SIGCONT           SIGTERM
```

---

## Quick Start

### Prerequisites

- Python 3.6+
- macOS or Linux

### Installation

```bash
git clone https://github.com/Quinn243/clawguard.git
cd clawguard
pip install -r requirements.txt
```

### Run

```bash
python main.py
```

The ClawGuard window will appear. Click **Turn ON** to start monitoring.

---

## Architecture

ClawGuard is built around four loosely coupled modules:

```
clawguard/
├── main.py                              # Entry point — wires all modules together
├── requirements.txt
└── clawguard/
    ├── models.py                        # Shared data models (RiskLevel, CommandInfo, ValidationResult)
    ├── validation/                      # Module 1: Validation Service
    │   ├── service.py                   #   Pluggable rule engine (strategy pattern)
    │   └── rules/
    │       └── default_rules.py         #   5 built-in risk detection rules
    ├── judge/                           # Module 2: Command Origin Judge
    │   └── origin_judge.py              #   Process-tree ancestry check for OpenClaw
    ├── monitor/                         # Module 3: Command Monitor
    │   └── command_monitor.py           #   Background process scanner + approval workflow
    └── ui/                              # Module 4: UI Layer
        └── app.py                       #   tkinter window + system tray + approval dialog
```

### Module Overview

| Module | Responsibility | Key Design |
|---|---|---|
| **Validation Service** | Takes a command string, returns a risk level and description | Strategy pattern — rules are registered/removed at runtime |
| **Origin Judge** | Determines whether a command was initiated by OpenClaw | Walks the process parent chain looking for OpenClaw identifiers |
| **Command Monitor** | Watches for new process creation on the host | psutil polling + SIGSTOP/SIGCONT for pre-approval suspension |
| **UI Layer** | User-facing desktop interface | tkinter with system tray, toggle, threshold picker, live log |

---

## Built-in Rules

| Rule | Detects | Example | Risk Level |
|---|---|---|---|
| `DestructiveCommandRule` | Recursive deletion, disk formatting, fork bombs | `rm -rf /`, `mkfs`, `dd of=/dev/sda` | Critical / High |
| `PrivilegeEscalationRule` | Sudo, permission changes, ownership changes | `sudo su`, `chmod 777`, `chown root` | Critical / High / Medium |
| `NetworkExfiltrationRule` | Data exfiltration, netcat connections | `curl -d`, `scp user@host:`, `nc` | High / Medium |
| `FileSystemModificationRule` | Writes to sensitive system files | `echo >> /etc/passwd`, `crontab -e` | Critical / High |
| `ScriptExecutionRule` | Download-and-execute, eval, inline scripts | `curl ... \| bash`, `eval`, `python -c` | Critical / High / Medium |

---

## Extending Rules

The Validation Service uses a **plugin architecture**. Adding a new rule takes three steps:

### 1. Create a Rule Class

```python
# clawguard/validation/rules/my_rule.py

from typing import Optional

from clawguard.validation.service import ValidationRule
from clawguard.models import CommandInfo, ValidationResult, RiskLevel

class DockerEscapeRule(ValidationRule):
    @property
    def name(self) -> str:
        return "docker_escape"

    def evaluate(self, command_info: CommandInfo) -> Optional[ValidationResult]:
        if "--privileged" in command_info.full_command:
            return ValidationResult(
                risk_level=RiskLevel.CRITICAL,
                description="Docker container with --privileged flag (potential escape)",
                rule_name=self.name,
            )
        return None
```

### 2. Register It

```python
from clawguard.validation.rules.my_rule import DockerEscapeRule

validation_service.register_rule(DockerEscapeRule())
```

### 3. Done

The new rule is immediately active — no core code changes needed.

---

## Configuration

| Setting | Default | Description |
|---|---|---|
| Approval Threshold | `High` | Commands at or above this risk level require manual approval |
| Poll Interval | `0.5s` | How frequently the monitor scans for new processes |
| OpenClaw Identifiers | `openclaw`, `open-claw`, `open_claw` | Process names/args used to identify OpenClaw ancestry |

---

## Roadmap

- [ ] Native macOS menu bar integration
- [ ] Windows support
- [ ] Command allowlisting / blocklisting
- [ ] Rule configuration via YAML/JSON
- [ ] Notification center integration
- [ ] Audit log export (JSON / CSV)
- [ ] Multi-AI-tool support (beyond OpenClaw)

---

## Contributing

Contributions are welcome! Please open an issue first to discuss what you'd like to change.

1. Fork the repository
2. Create your feature branch (`git checkout -b feature/amazing-feature`)
3. Commit your changes (`git commit -m 'Add amazing feature'`)
4. Push to the branch (`git push origin feature/amazing-feature`)
5. Open a Pull Request

---

## License

This project is licensed under the MIT License — see the [LICENSE](LICENSE) file for details.

---

<p align="center">
  <sub>Built with care to keep AI-assisted development safe.</sub>
</p>
