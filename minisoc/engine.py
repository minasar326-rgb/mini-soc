"""The monitoring engine: feeds log lines through the parser and rule engine,
stores events, and dispatches alerts."""

from __future__ import annotations

import os
import time
from datetime import datetime
from pathlib import Path

from .alerter import Alerter
from .parser import parse_line
from .rules import RuleEngine
from .store import Store

DEFAULT_LOG_CANDIDATES = [
    "/var/log/auth.log",          # Debian / Ubuntu / Kali
    "/var/log/secure",            # RHEL / CentOS / Fedora
]


def find_auth_log() -> str | None:
    for p in DEFAULT_LOG_CANDIDATES:
        if os.path.exists(p) and os.access(p, os.R_OK):
            return p
    return None


class Engine:
    def __init__(self, store: Store, alerter: Alerter | None = None):
        self.store = store
        self.rules = RuleEngine(store)
        self.alerter = alerter or Alerter()
        self.events_seen = 0
        self.alerts_raised = 0

    def process_line(self, line: str) -> dict | None:
        event = parse_line(line)
        if event is None:
            return None
        self.store.add_event(event)
        self.events_seen += 1
        for alert in self.rules.evaluate(event):
            self.store.add_alert(alert)
            self.alerts_raised += 1
            self.alerter.dispatch(alert)
        return event

    def process_text(self, text: str) -> int:
        n = 0
        for line in text.splitlines():
            if self.process_line(line):
                n += 1
        return n

    # ---------------- file monitoring ----------------

    def scan_file(self, path: str) -> int:
        """One-shot: parse an entire log file (used for first import)."""
        with open(path, "r", errors="replace") as fh:
            return self.process_text(fh.read())

    def tail(self, path: str, stop_flag=None, from_end: bool = True,
             poll: float = 0.5):
        """Follow a growing log file like `tail -F` (handles rotation)."""
        pos = 0
        inode = None
        while stop_flag is None or not stop_flag():
            try:
                st = os.stat(path)
            except FileNotFoundError:
                time.sleep(poll)
                continue
            if inode != st.st_ino:
                inode = st.st_ino
                pos = st.st_size if from_end else 0
                from_end = False
            if st.st_size < pos:      # truncated / rotated
                pos = 0
            if st.st_size > pos:
                with open(path, "r", errors="replace") as fh:
                    fh.seek(pos)
                    data = fh.read()
                    pos = fh.tell()
                self.process_text(data)
            time.sleep(poll)


def default_db_path() -> str:
    """Writable per-user DB location; falls back to ./minisoc.db."""
    xdg = os.environ.get("XDG_DATA_HOME") or str(Path.home() / ".local" / "share")
    d = Path(xdg) / "minisoc"
    try:
        d.mkdir(parents=True, exist_ok=True)
        probe = d / ".probe"
        probe.touch()
        probe.unlink()
        return str(d / "minisoc.db")
    except OSError:
        return str(Path.cwd() / "minisoc.db")
