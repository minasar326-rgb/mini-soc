"""Parsers for Linux authentication log lines (auth.log / secure / journald sshd).

Every parser returns a normalized event dict or None:
    {
        "timestamp": datetime (UTC-naive),
        "source":    "sshd" | "sudo" | "pam" | ...,
        "event_type": login_failed | login_success | invalid_user |
                      sudo_command | sudo_failed | other,
        "user":      str | None,
        "ip":        str | None,
        "raw":       original line,
        "details":   extra info dict,
    }
"""

from __future__ import annotations

import re
from datetime import datetime

# --- syslog timestamp: "Dec  3 04:12:44" (year-less, assume current year) ---
SYSLOG_TS = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})")

# ISO timestamp used by journald -o short-iso / rsyslog high-precision
ISO_TS = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:[+-]\d{2}:?\d{2})?)"
)

SSHD_FAILED = re.compile(
    r"Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+) port (?P<port>\d+)"
)
SSHD_INVALID = re.compile(
    r"Invalid user (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+)(?: port (?P<port>\d+))?"
)
SSHD_ACCEPTED = re.compile(
    r"Accepted (?:password|publickey|keyboard-interactive/pam) for (?P<user>\S+) from (?P<ip>[\d.:a-fA-F]+) port (?P<port>\d+)"
)
PAM_AUTH_FAILURE = re.compile(
    r"authentication failure;.*?(?:rhost=(?P<ip>\S+))?.*?user=(?P<user>\S+)"
)
SUDO_CMD = re.compile(
    r"sudo(?:\[\d+\])?:\s+(?P<user>\S+)\s+:.*?COMMAND=(?P<cmd>.*)$"
)
SUDO_AUTH_FAILURE = re.compile(
    r"sudo(?:\[\d+\])?:\s+(?P<user>\S+)\s+:.*?(?P<n>\d+) incorrect password attempt"
)

# --- account lifecycle (persistence indicators) ---
USERADD_NEW = re.compile(r"useradd\[\d+\]: new user: name=(?P<user>[^,\s]+)")
USERDEL = re.compile(r"userdel\[\d+\]: delete user '(?P<user>[^']+)'")
USERMOD_GROUP = re.compile(
    r"usermod\[\d+\]:.*add '(?P<user>[^']+)' to group '(?P<group>[^']+)'")
PASSWD_CHANGE = re.compile(
    r"passwd\[\d+\]: password for '(?P<user>[^']+)' changed by '(?P<by>[^']+)'")

# --- su (privilege escalation) ---
SU_SUCCESS = re.compile(r"su\[\d+\]: Successful su for (?P<user>\S+) by (?P<by>\S+)")
SU_FAILED = re.compile(
    r"su\[\d+\]: pam_unix\(su:auth\): authentication failure;.*?user=(?P<user>\S+)")

# --- sshd connection-level (scan / spray precursors) ---
SSHD_CONNECTION = re.compile(
    r"sshd\[\d+\]: Connection from (?P<ip>[\d.:a-fA-F]+) port (?P<port>\d+)")
SSHD_MAX_AUTH = re.compile(
    r"maximum authentication attempts exceeded for .* from (?P<ip>[\d.:a-fA-F]+)")
SSHD_NO_IDENT = re.compile(
    r"Did not receive identification string from (?P<ip>[\d.:a-fA-F]+)")

# --- cron (persistence) ---
CRON_REPLACE = re.compile(
    r"crontab\[\d+\]: \((?P<user>\S+)\) REPLACE \((?P<foruser>\S+)\)")


def _parse_timestamp(line: str) -> datetime | None:
    m = ISO_TS.match(line)
    if m:
        ts = m.group("ts").replace("T", " ")
        # strip timezone to keep naive local time (consistent with syslog)
        ts = re.sub(r"([+-]\d{2}:?\d{2})$", "", ts).split(".")[0]
        try:
            return datetime.strptime(ts, "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None
    m = SYSLOG_TS.match(line)
    if m:
        try:
            dt = datetime.strptime(m.group("ts"), "%b %d %H:%M:%S")
            return dt.replace(year=datetime.now().year)
        except ValueError:
            return None
    return None


def parse_line(line: str) -> dict | None:
    """Parse one log line into a normalized event, or None if not security-relevant."""
    line = line.rstrip("\n")
    if not line.strip():
        return None

    ts = _parse_timestamp(line) or datetime.now()

    m = SSHD_FAILED.search(line)
    if m:
        user = m.group("user")
        invalid = "invalid user" in line.lower()
        return {
            "timestamp": ts,
            "source": "sshd",
            "event_type": "invalid_user" if invalid else "login_failed",
            "user": user,
            "ip": m.group("ip"),
            "raw": line,
            "details": {"port": int(m.group("port"))},
        }

    m = SSHD_INVALID.search(line)
    if m:
        return {
            "timestamp": ts,
            "source": "sshd",
            "event_type": "invalid_user",
            "user": m.group("user"),
            "ip": m.group("ip"),
            "raw": line,
            "details": {"port": int(m.group("port")) if m.group("port") else None},
        }

    m = SSHD_ACCEPTED.search(line)
    if m:
        return {
            "timestamp": ts,
            "source": "sshd",
            "event_type": "login_success",
            "user": m.group("user"),
            "ip": m.group("ip"),
            "raw": line,
            "details": {"port": int(m.group("port"))},
        }

    m = SUDO_AUTH_FAILURE.search(line)
    if m:
        return {
            "timestamp": ts,
            "source": "sudo",
            "event_type": "sudo_failed",
            "user": m.group("user"),
            "ip": None,
            "raw": line,
            "details": {"attempts": int(m.group("n"))},
        }

    m = SUDO_CMD.search(line)
    if m:
        return {
            "timestamp": ts,
            "source": "sudo",
            "event_type": "sudo_command",
            "user": m.group("user"),
            "ip": None,
            "raw": line,
            "details": {"command": m.group("cmd").strip()},
        }

    m = SU_FAILED.search(line)
    if m:
        return {
            "timestamp": ts,
            "source": "su",
            "event_type": "su_failed",
            "user": m.group("user"),
            "ip": None,
            "raw": line,
            "details": {},
        }

    m = SU_SUCCESS.search(line)
    if m:
        return {
            "timestamp": ts,
            "source": "su",
            "event_type": "su_success",
            "user": m.group("user"),
            "ip": None,
            "raw": line,
            "details": {"by": m.group("by")},
        }

    m = USERMOD_GROUP.search(line)
    if m:
        return {
            "timestamp": ts,
            "source": "usermod",
            "event_type": "account_modified",
            "user": m.group("user"),
            "ip": None,
            "raw": line,
            "details": {"group": m.group("group")},
        }

    m = USERADD_NEW.search(line)
    if m:
        return {
            "timestamp": ts,
            "source": "useradd",
            "event_type": "account_created",
            "user": m.group("user"),
            "ip": None,
            "raw": line,
            "details": {},
        }

    m = USERDEL.search(line)
    if m:
        return {
            "timestamp": ts,
            "source": "userdel",
            "event_type": "account_deleted",
            "user": m.group("user"),
            "ip": None,
            "raw": line,
            "details": {},
        }

    m = PASSWD_CHANGE.search(line)
    if m:
        return {
            "timestamp": ts,
            "source": "passwd",
            "event_type": "password_changed",
            "user": m.group("user"),
            "ip": None,
            "raw": line,
            "details": {"by": m.group("by")},
        }

    m = CRON_REPLACE.search(line)
    if m:
        return {
            "timestamp": ts,
            "source": "crontab",
            "event_type": "cron_modified",
            "user": m.group("user"),
            "ip": None,
            "raw": line,
            "details": {"for_user": m.group("foruser")},
        }

    m = SSHD_MAX_AUTH.search(line)
    if m:
        return {
            "timestamp": ts,
            "source": "sshd",
            "event_type": "max_auth_exceeded",
            "user": None,
            "ip": m.group("ip"),
            "raw": line,
            "details": {},
        }

    m = SSHD_NO_IDENT.search(line)
    if m:
        return {
            "timestamp": ts,
            "source": "sshd",
            "event_type": "scanner_probe",
            "user": None,
            "ip": m.group("ip"),
            "raw": line,
            "details": {},
        }

    m = SSHD_CONNECTION.search(line)
    if m:
        return {
            "timestamp": ts,
            "source": "sshd",
            "event_type": "ssh_connection",
            "user": None,
            "ip": m.group("ip"),
            "raw": line,
            "details": {"port": int(m.group("port"))},
        }

    m = PAM_AUTH_FAILURE.search(line)
    if m and "sudo" not in line:
        ip = m.group("ip")
        if ip and ip.startswith("::ffff:"):
            ip = ip[7:]
        return {
            "timestamp": ts,
            "source": "pam",
            "event_type": "login_failed",
            "user": m.group("user"),
            "ip": ip,
            "raw": line,
            "details": {},
        }

    return None
