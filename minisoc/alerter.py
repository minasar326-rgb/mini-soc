"""Alert dispatchers: console, optional webhook, optional email, optional auto-block.

All channels are configured through environment variables or config.json next to
soc.py (see README). Everything degrades gracefully: with no configuration the
console channel still shows every alert.
"""

from __future__ import annotations

import json
import os
import smtplib
import subprocess
import urllib.request
from email.message import EmailMessage

SEVERITY_COLOR = {
    "critical": "\033[1;31m",   # bold red
    "high": "\033[31m",         # red
    "medium": "\033[33m",       # yellow
    "low": "\033[36m",          # cyan
}
RESET = "\033[0m"


class Alerter:
    def __init__(self, config: dict | None = None, quiet: bool = False):
        cfg = config or {}
        self.quiet = quiet
        self.webhook_url = os.environ.get("MINISOC_WEBHOOK") or cfg.get("webhook_url")
        self.email_cfg = cfg.get("email") or {}
        self.auto_block = bool(cfg.get("auto_block"))
        self.block_command = cfg.get(
            "block_command",
            "iptables -A INPUT -s {ip} -j DROP")

    # ---------------- channels ----------------

    def dispatch(self, alert: dict):
        self._console(alert)
        if self.webhook_url:
            self._webhook(alert)
        if self.email_cfg.get("enabled"):
            self._email(alert)
        if self.auto_block and alert.get("ip") and alert["rule"] in (
                "ssh_brute_force", "breach_after_brute_force"):
            self._block(alert)

    def _console(self, alert: dict):
        if self.quiet:
            return
        color = SEVERITY_COLOR.get(alert["severity"], "")
        ts = alert["timestamp"].strftime("%Y-%m-%d %H:%M:%S")
        print(f"{color}[{alert['severity'].upper():8s}]{RESET} {ts}  "
              f"{alert['title_en']}  |  {alert['title_ar']}")
        print(f"           {alert['description_en']}")

    def _webhook(self, alert: dict):
        """POST the alert as JSON (Slack/Discord/Telegram-bot compatible bodies
        can be adapted; a plain JSON POST works with most hook receivers)."""
        payload = json.dumps({
            "rule": alert["rule"],
            "severity": alert["severity"],
            "title": alert["title_en"],
            "title_ar": alert["title_ar"],
            "description": alert["description_en"],
            "ip": alert.get("ip"),
            "user": alert.get("user"),
            "timestamp": alert["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
        }).encode()
        req = urllib.request.Request(
            self.webhook_url, data=payload,
            headers={"Content-Type": "application/json"})
        try:
            urllib.request.urlopen(req, timeout=5).read()
        except Exception as exc:  # never let alerting crash the engine
            print(f"[alerter] webhook failed: {exc}")

    def _email(self, alert: dict):
        c = self.email_cfg
        try:
            msg = EmailMessage()
            msg["Subject"] = f"[MiniSOC/{alert['severity']}] {alert['title_en']}"
            msg["From"] = c["from"]
            msg["To"] = c["to"]
            msg.set_content(
                f"{alert['title_en']}\n{alert['title_ar']}\n\n"
                f"{alert['description_en']}\n\n{alert['description_ar']}\n\n"
                f"Rule: {alert['rule']}\nIP: {alert.get('ip')}\n"
                f"User: {alert.get('user')}\nTime: {alert['timestamp']}\n")
            with smtplib.SMTP(c["smtp_host"], int(c.get("smtp_port", 587)),
                              timeout=10) as s:
                s.starttls()
                if c.get("username"):
                    s.login(c["username"], c.get("password", ""))
                s.send_message(msg)
        except Exception as exc:
            print(f"[alerter] email failed: {exc}")

    def _block(self, alert: dict):
        """Auto-block the attacking IP. Disabled by default; enable only with
        auto_block:true after reviewing the block_command for your firewall."""
        cmd = self.block_command.format(ip=alert["ip"])
        try:
            subprocess.run(cmd, shell=True, check=True, timeout=10,
                           capture_output=True)
            print(f"[alerter] blocked {alert['ip']}: {cmd}")
        except Exception as exc:
            print(f"[alerter] auto-block failed: {exc}")
