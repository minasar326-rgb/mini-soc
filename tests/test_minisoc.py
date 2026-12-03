"""Unit tests: parser coverage + end-to-end detection of the demo scenario.

Run:  python3 tests/test_minisoc.py
"""

import sys
import tempfile
import unittest
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from minisoc.demo import build_scenario
from minisoc.engine import Engine
from minisoc.parser import parse_line
from minisoc.store import Store


class TestParser(unittest.TestCase):
    def test_failed_password(self):
        e = parse_line("Dec  3 04:12:44 kali sshd[1234]: Failed password for admin from 10.0.0.5 port 4432 ssh2")
        self.assertEqual(e["event_type"], "login_failed")
        self.assertEqual(e["user"], "admin")
        self.assertEqual(e["ip"], "10.0.0.5")

    def test_invalid_user(self):
        e = parse_line("Dec  3 04:12:44 kali sshd[1234]: Invalid user oracle from 10.0.0.5 port 4432")
        self.assertEqual(e["event_type"], "invalid_user")
        self.assertEqual(e["user"], "oracle")

    def test_failed_invalid_user(self):
        e = parse_line("Dec  3 04:12:44 kali sshd[1234]: Failed password for invalid user oracle from 10.0.0.5 port 4432 ssh2")
        self.assertEqual(e["event_type"], "invalid_user")

    def test_accepted(self):
        e = parse_line("Dec  3 04:12:44 kali sshd[1234]: Accepted publickey for mina from 192.168.1.15 port 51000 ssh2")
        self.assertEqual(e["event_type"], "login_success")
        self.assertEqual(e["ip"], "192.168.1.15")

    def test_iso_timestamp(self):
        e = parse_line("2026-12-03T04:12:44+02:00 kali sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2")
        self.assertEqual(e["timestamp"], datetime(2026, 12, 3, 4, 12, 44))

    def test_sudo_command(self):
        e = parse_line("Dec  3 04:12:44 kali sudo:    mina : TTY=pts/0 ; PWD=/home/mina ; USER=root ; COMMAND=/usr/bin/apt update")
        self.assertEqual(e["event_type"], "sudo_command")
        self.assertIn("apt update", e["details"]["command"])

    def test_sudo_failed(self):
        e = parse_line("Dec  3 04:12:44 kali sudo:    admin : 3 incorrect password attempts ; TTY=pts/2 ; PWD=/home/admin ; USER=root ; COMMAND=/bin/cat /etc/shadow")
        self.assertEqual(e["event_type"], "sudo_failed")
        self.assertEqual(e["details"]["attempts"], 3)

    def test_noise_is_ignored(self):
        self.assertIsNone(parse_line("Dec  3 04:12:44 kali CRON[1]: pam_unix(cron:session): session opened for user root"))
        self.assertIsNone(parse_line(""))
        self.assertIsNone(parse_line("this is not a log line"))


class TestDetection(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.store = Store(Path(self.tmp.name) / "t.db")
        self.engine = Engine(self.store)

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def alerts_by_rule(self):
        out = {}
        for a in self.store.recent_alerts(1000):
            out.setdefault(a["rule"], []).append(a)
        return out

    def test_demo_scenario_detections(self):
        self.engine.process_text("\n".join(build_scenario()))
        rules = self.alerts_by_rule()
        # the scenario must trigger the headline detections
        self.assertIn("ssh_brute_force", rules)
        self.assertIn("user_enumeration", rules)
        self.assertIn("breach_after_brute_force", rules)
        self.assertIn("root_login_attempt", rules)
        self.assertIn("sudo_brute", rules)
        self.assertIn("unusual_hours", rules)
        # brute force alert is critical
        self.assertEqual(rules["ssh_brute_force"][0]["severity"], "critical")

    def test_brute_force_threshold(self):
        base = datetime.now()
        lines = []
        for i in range(4):   # below threshold - no alert
            t = base + timedelta(seconds=i)
            lines.append(t.strftime("%b %d %H:%M:%S") +
                         f" kali sshd[1]: Failed password for admin from 9.9.9.9 port {1000+i} ssh2")
        self.engine.process_text("\n".join(lines))
        self.assertEqual(self.alerts_by_rule().get("ssh_brute_force"), None)
        t = base + timedelta(seconds=4)
        self.engine.process_line(t.strftime("%b %d %H:%M:%S") +
                                 " kali sshd[1]: Failed password for admin from 9.9.9.9 port 1004 ssh2")
        self.assertTrue(self.alerts_by_rule().get("ssh_brute_force"))

    def test_single_failures_no_false_positive(self):
        base = datetime.now()
        for i in range(3):
            t = base - timedelta(hours=i + 1)
            self.engine.process_line(t.strftime("%b %d %H:%M:%S") +
                                     f" kali sshd[1]: Failed password for mina from 192.168.1.15 port {2000+i} ssh2")
        self.assertEqual(self.store.stats()["total_alerts"], 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
