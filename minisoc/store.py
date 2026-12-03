"""SQLite persistence for events and alerts (stdlib sqlite3, zero dependencies)."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta
from pathlib import Path

SCHEMA = """
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    source TEXT NOT NULL,
    event_type TEXT NOT NULL,
    user TEXT,
    ip TEXT,
    raw TEXT,
    details TEXT
);
CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts);
CREATE INDEX IF NOT EXISTS idx_events_ip ON events(ip);
CREATE INDEX IF NOT EXISTS idx_events_type ON events(event_type);

CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL,
    rule TEXT NOT NULL,
    severity TEXT NOT NULL,
    title_ar TEXT NOT NULL,
    title_en TEXT NOT NULL,
    description_ar TEXT NOT NULL,
    description_en TEXT NOT NULL,
    ip TEXT,
    user TEXT,
    evidence TEXT,
    acknowledged INTEGER DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_alerts_ts ON alerts(ts);
CREATE INDEX IF NOT EXISTS idx_alerts_sev ON alerts(severity);

CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT
);
"""

SEVERITIES = ("critical", "high", "medium", "low")


class Store:
    def __init__(self, db_path: str | Path):
        self.db_path = str(db_path)
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._conn = sqlite3.connect(self.db_path, check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(SCHEMA)
        self._conn.commit()

    def close(self):
        self._conn.close()

    # ---------------- events ----------------

    def add_event(self, event: dict) -> int:
        cur = self._conn.execute(
            "INSERT INTO events (ts, source, event_type, user, ip, raw, details)"
            " VALUES (?,?,?,?,?,?,?)",
            (
                event["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                event["source"],
                event["event_type"],
                event.get("user"),
                event.get("ip"),
                event.get("raw"),
                json.dumps(event.get("details") or {}, ensure_ascii=False),
            ),
        )
        self._conn.commit()
        return cur.lastrowid

    def recent_events(self, limit: int = 100, event_type: str | None = None) -> list[dict]:
        if event_type:
            rows = self._conn.execute(
                "SELECT * FROM events WHERE event_type=? ORDER BY id DESC LIMIT ?",
                (event_type, limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT * FROM events ORDER BY id DESC LIMIT ?", (limit,)
            ).fetchall()
        return [dict(r) for r in rows]

    def count_events_since(self, event_types: tuple[str, ...], ip: str | None,
                           since: datetime) -> int:
        placeholders = ",".join("?" for _ in event_types)
        q = f"SELECT COUNT(*) c FROM events WHERE event_type IN ({placeholders}) AND ts>=?"
        params: list = list(event_types) + [since.strftime("%Y-%m-%d %H:%M:%S")]
        if ip is not None:
            q += " AND ip=?"
            params.append(ip)
        return self._conn.execute(q, params).fetchone()["c"]

    def distinct_values_since(self, column: str, event_types: tuple[str, ...],
                              ip: str, since: datetime) -> set[str]:
        assert column in ("user", "ip")
        placeholders = ",".join("?" for _ in event_types)
        rows = self._conn.execute(
            f"SELECT DISTINCT {column} v FROM events WHERE event_type IN ({placeholders})"
            " AND ip=? AND ts>=?",
            list(event_types) + [ip, since.strftime("%Y-%m-%d %H:%M:%S")],
        ).fetchall()
        return {r["v"] for r in rows if r["v"]}

    def ip_has_success_ever_before(self, ip: str, before: datetime) -> bool:
        row = self._conn.execute(
            "SELECT 1 FROM events WHERE event_type='login_success' AND ip=? AND ts<? LIMIT 1",
            (ip, before.strftime("%Y-%m-%d %H:%M:%S")),
        ).fetchone()
        return row is not None

    def user_fail_counts_since(self, ip: str, since: datetime) -> dict:
        """{user: failed attempts} for one source IP - password-spray analysis."""
        rows = self._conn.execute(
            "SELECT user, COUNT(*) c FROM events"
            " WHERE event_type IN ('login_failed','invalid_user') AND ip=? AND ts>=?"
            " AND user IS NOT NULL GROUP BY user",
            (ip, since.strftime("%Y-%m-%d %H:%M:%S")),
        ).fetchall()
        return {r["user"]: r["c"] for r in rows}

    def distinct_ips_for_user_success_since(self, user: str, since: datetime) -> set:
        rows = self._conn.execute(
            "SELECT DISTINCT ip FROM events WHERE event_type='login_success'"
            " AND user=? AND ts>=? AND ip IS NOT NULL",
            (user, since.strftime("%Y-%m-%d %H:%M:%S")),
        ).fetchall()
        return {r["ip"] for r in rows}

    def success_times(self, user: str, ip: str, limit: int = 10) -> list:
        """Most recent successful login timestamps for user+ip, newest first."""
        rows = self._conn.execute(
            "SELECT ts FROM events WHERE event_type='login_success' AND user=? AND ip=?"
            " ORDER BY id DESC LIMIT ?",
            (user, ip, limit),
        ).fetchall()
        out = []
        for r in rows:
            try:
                out.append(datetime.strptime(r["ts"], "%Y-%m-%d %H:%M:%S"))
            except ValueError:
                pass
        return out

    def events_for_ip(self, ip: str, limit: int = 400) -> list[dict]:
        """Oldest-first event history for one IP (incident timelines)."""
        rows = self._conn.execute(
            "SELECT * FROM (SELECT * FROM events WHERE ip=? ORDER BY id DESC LIMIT ?)"
            " ORDER BY id ASC",
            (ip, limit),
        ).fetchall()
        return [dict(r) for r in rows]

    def alerts_for_ip(self, ip: str, limit: int = 200) -> list[dict]:
        rows = self._conn.execute(
            "SELECT * FROM alerts WHERE ip=? ORDER BY id ASC LIMIT ?", (ip, limit),
        ).fetchall()
        return [dict(r) for r in rows]

    # ---------------- alerts ----------------

    def add_alert(self, alert: dict) -> int:
        cur = self._conn.execute(
            "INSERT INTO alerts (ts, rule, severity, title_ar, title_en,"
            " description_ar, description_en, ip, user, evidence)"
            " VALUES (?,?,?,?,?,?,?,?,?,?)",
            (
                alert["timestamp"].strftime("%Y-%m-%d %H:%M:%S"),
                alert["rule"],
                alert["severity"],
                alert["title_ar"],
                alert["title_en"],
                alert["description_ar"],
                alert["description_en"],
                alert.get("ip"),
                alert.get("user"),
                json.dumps(alert.get("evidence") or {}, ensure_ascii=False),
            ),
        )
        self._conn.commit()
        return cur.lastrowid

    def recent_alerts(self, limit: int = 100) -> list[dict]:
        rows = self._conn.execute(
            "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
        ).fetchall()
        return [dict(r) for r in rows]

    def acknowledge_alert(self, alert_id: int):
        self._conn.execute("UPDATE alerts SET acknowledged=1 WHERE id=?", (alert_id,))
        self._conn.commit()

    # ---------------- dashboard aggregates ----------------

    def stats(self) -> dict:
        c = self._conn
        out = {}
        out["total_events"] = c.execute("SELECT COUNT(*) c FROM events").fetchone()["c"]
        out["total_alerts"] = c.execute("SELECT COUNT(*) c FROM alerts").fetchone()["c"]
        out["open_alerts"] = c.execute(
            "SELECT COUNT(*) c FROM alerts WHERE acknowledged=0").fetchone()["c"]
        out["by_severity"] = {
            r["severity"]: r["c"]
            for r in c.execute(
                "SELECT severity, COUNT(*) c FROM alerts GROUP BY severity").fetchall()
        }
        for sev in SEVERITIES:
            out["by_severity"].setdefault(sev, 0)
        out["by_type"] = {
            r["event_type"]: r["c"]
            for r in c.execute(
                "SELECT event_type, COUNT(*) c FROM events GROUP BY event_type").fetchall()
        }
        out["top_attackers"] = [
            {"ip": r["ip"], "count": r["c"]}
            for r in c.execute(
                "SELECT ip, COUNT(*) c FROM events"
                " WHERE event_type IN ('login_failed','invalid_user') AND ip IS NOT NULL"
                " GROUP BY ip ORDER BY c DESC LIMIT 8").fetchall()
        ]
        out["top_users"] = [
            {"user": r["user"], "count": r["c"]}
            for r in c.execute(
                "SELECT user, COUNT(*) c FROM events"
                " WHERE event_type IN ('login_failed','invalid_user') AND user IS NOT NULL"
                " GROUP BY user ORDER BY c DESC LIMIT 8").fetchall()
        ]
        return out

    def timeline(self, hours: int = 24, buckets: int = 24) -> list[dict]:
        """Events per time bucket over the last `hours`."""
        now = datetime.now().replace(second=0, microsecond=0)
        span = timedelta(hours=hours)
        start = now - span
        bucket_secs = span.total_seconds() / buckets
        rows = self._conn.execute(
            "SELECT ts, event_type FROM events WHERE ts>=?",
            (start.strftime("%Y-%m-%d %H:%M:%S"),),
        ).fetchall()
        counts = [0] * buckets
        attacks = [0] * buckets
        for r in rows:
            try:
                ts = datetime.strptime(r["ts"], "%Y-%m-%d %H:%M:%S")
            except ValueError:
                continue
            idx = int((ts - start).total_seconds() // bucket_secs)
            if 0 <= idx < buckets:
                counts[idx] += 1
                if r["event_type"] in ("login_failed", "invalid_user", "sudo_failed"):
                    attacks[idx] += 1
        return [
            {
                "label": (start + timedelta(seconds=bucket_secs * i)).strftime("%H:%M"),
                "events": counts[i],
                "attacks": attacks[i],
            }
            for i in range(buckets)
        ]

    # ---------------- housekeeping ----------------

    def get_meta(self, key: str, default: str | None = None) -> str | None:
        row = self._conn.execute("SELECT value FROM meta WHERE key=?", (key,)).fetchone()
        return row["value"] if row else default

    def set_meta(self, key: str, value: str):
        self._conn.execute(
            "INSERT INTO meta (key, value) VALUES (?,?)"
            " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
            (key, value),
        )
        self._conn.commit()

    def clear_all(self):
        self._conn.executescript("DELETE FROM alerts; DELETE FROM events; DELETE FROM meta;")
        self._conn.commit()
