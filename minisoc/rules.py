"""Detection rules. Each rule inspects a normalized event plus recent history
from the Store and returns alert dicts to raise.

Alert dict:
    timestamp, rule, severity, title_ar, title_en,
    description_ar, description_en, ip, user, evidence
"""

from __future__ import annotations

from datetime import datetime, timedelta

# --- tunables ---
BRUTE_FORCE_THRESHOLD = 5          # failed logins
BRUTE_FORCE_WINDOW = timedelta(minutes=5)
INVALID_USER_THRESHOLD = 3         # distinct usernames probed
INVALID_USER_WINDOW = timedelta(minutes=5)
SUCCESS_AFTER_ATTACK_WINDOW = timedelta(minutes=15)
UNUSUAL_HOURS = range(0, 5)        # 00:00 - 04:59 local
BRUTE_FORCE_COOLDOWN = timedelta(minutes=10)


def _alert(ts: datetime, rule: str, severity: str,
           title_ar: str, title_en: str,
           desc_ar: str, desc_en: str,
           ip=None, user=None, evidence=None) -> dict:
    return {
        "timestamp": ts,
        "rule": rule,
        "severity": severity,
        "title_ar": title_ar,
        "title_en": title_en,
        "description_ar": desc_ar,
        "description_en": desc_en,
        "ip": ip,
        "user": user,
        "evidence": evidence or {},
    }


class RuleEngine:
    """Stateful rule evaluation over the event stream."""

    def __init__(self, store):
        self.store = store
        # in-memory cooldowns so one attack wave raises one alert per window
        self._last_bruteforce_alert: dict[str, datetime] = {}
        self._last_invalid_scan_alert: dict[str, datetime] = {}
        self._last_root_alert: dict[str, datetime] = {}
        self._attacked_ips: dict[str, datetime] = {}   # ip -> last brute-force time

    def evaluate(self, event: dict) -> list[dict]:
        """Called AFTER the event has been stored. Returns alerts to raise."""
        alerts = []
        etype = event["event_type"]
        ip = event.get("ip")
        ts = event["timestamp"]

        if etype in ("login_failed", "invalid_user") and ip:
            alerts.extend(self._check_brute_force(event))
            if etype == "invalid_user":
                alerts.extend(self._check_user_scan(event))
            if ((event.get("user") or "").lower() == "root"
                    and (ip not in self._last_root_alert
                         or ts - self._last_root_alert[ip] >= BRUTE_FORCE_COOLDOWN)):
                self._last_root_alert[ip] = ts
                alerts.append(_alert(
                    ts, "root_login_attempt", "high",
                    "محاولة دخول بحساب root",
                    "Root login attempt",
                    f"محاولة تسجيل دخول فاشلة لحساب root من العنوان {ip}. "
                    "دخول root المباشر عبر SSH خطر ويجب تعطيله.",
                    f"Failed root login from {ip}. "
                    "Direct root SSH login is dangerous and should be disabled.",
                    ip=ip, user="root",
                    evidence={"raw": event.get("raw", "")[:300]},
                ))

        elif etype == "login_success" and ip:
            alerts.extend(self._check_success_after_attack(event))
            alerts.extend(self._check_first_seen_ip(event))
            alerts.extend(self._check_unusual_hours(event))

        elif etype == "sudo_failed":
            n = (event.get("details") or {}).get("attempts", 1)
            if n >= 2:
                alerts.append(_alert(
                    ts, "sudo_brute", "medium",
                    "محاولات sudo فاشلة متكررة",
                    "Repeated failed sudo attempts",
                    f"المستخدم {event.get('user')} فشل {n} مرات متتالية في sudo. "
                    "قد يكون حسابًا مخترقًا يحاول رفع الصلاحيات.",
                    f"User {event.get('user')} failed sudo {n} times in a row. "
                    "Possibly a compromised account attempting privilege escalation.",
                    user=event.get("user"),
                    evidence={"raw": event.get("raw", "")[:300]},
                ))

        return alerts

    # ---------------- rules ----------------

    def _check_brute_force(self, event: dict) -> list[dict]:
        ip, ts = event["ip"], event["timestamp"]
        since = ts - BRUTE_FORCE_WINDOW
        count = self.store.count_events_since(
            ("login_failed", "invalid_user"), ip, since)
        if count < BRUTE_FORCE_THRESHOLD:
            return []
        last = self._last_bruteforce_alert.get(ip)
        if last and ts - last < BRUTE_FORCE_COOLDOWN:
            return []
        self._last_bruteforce_alert[ip] = ts
        self._attacked_ips[ip] = ts
        users = sorted(self.store.distinct_values_since(
            "user", ("login_failed", "invalid_user"), ip, since))
        return [_alert(
            ts, "ssh_brute_force", "critical",
            "هجوم تخمين كلمات المرور (Brute Force)",
            "SSH brute-force attack",
            f"رُصدت {count} محاولة دخول فاشلة من {ip} خلال "
            f"{int(BRUTE_FORCE_WINDOW.total_seconds() // 60)} دقائق على الحسابات: "
            f"{', '.join(users[:10])}. هذا النمط مطابق لهجوم Brute Force. "
            "الإجراء المقترح: احظر العنوان فورًا (fail2ban / iptables).",
            f"{count} failed logins from {ip} within "
            f"{int(BRUTE_FORCE_WINDOW.total_seconds() // 60)} minutes against: "
            f"{', '.join(users[:10])}. Pattern matches a brute-force attack. "
            "Recommended: block the IP immediately (fail2ban / iptables).",
            ip=ip, evidence={"failed_count": count, "users": users[:20]},
        )]

    def _check_user_scan(self, event: dict) -> list[dict]:
        ip, ts = event["ip"], event["timestamp"]
        since = ts - INVALID_USER_WINDOW
        users = self.store.distinct_values_since("user", ("invalid_user",), ip, since)
        if len(users) < INVALID_USER_THRESHOLD:
            return []
        last = self._last_invalid_scan_alert.get(ip)
        if last and ts - last < BRUTE_FORCE_COOLDOWN:
            return []
        self._last_invalid_scan_alert[ip] = ts
        return [_alert(
            ts, "user_enumeration", "medium",
            "فحص أسماء مستخدمين (User Enumeration)",
            "Username enumeration scan",
            f"العنوان {ip} جرّب {len(users)} اسم مستخدم غير موجود "
            f"({', '.join(sorted(users)[:10])}). المهاجم يبحث عن حسابات صالحة.",
            f"{ip} probed {len(users)} non-existent usernames "
            f"({', '.join(sorted(users)[:10])}). The attacker is hunting valid accounts.",
            ip=ip, evidence={"usernames": sorted(users)[:30]},
        )]

    def _check_success_after_attack(self, event: dict) -> list[dict]:
        ip, ts = event["ip"], event["timestamp"]
        attacked_at = self._attacked_ips.get(ip)
        if attacked_at is None:
            # fall back to DB: any brute-force-density failures recently?
            since = ts - SUCCESS_AFTER_ATTACK_WINDOW
            fails = self.store.count_events_since(
                ("login_failed", "invalid_user"), ip, since)
            if fails < BRUTE_FORCE_THRESHOLD:
                return []
        return [_alert(
            ts, "breach_after_brute_force", "critical",
            "اشتباه اختراق: دخول ناجح بعد هجوم",
            "Suspected breach: login succeeded after attack",
            f"تسجيل دخول ناجح للمستخدم {event.get('user')} من {ip} "
            "بعد موجة محاولات فاشلة مباشرة. عامل الجهاز كمخترق حتى إثبات العكس: "
            "غيّر كلمة المرور، راجع الجلسات، وافحص الملفات.",
            f"Successful login for {event.get('user')} from {ip} "
            "right after a wave of failed attempts. Treat the host as breached "
            "until proven otherwise: rotate passwords, review sessions, inspect files.",
            ip=ip, user=event.get("user"),
            evidence={"raw": event.get("raw", "")[:300]},
        )]

    def _check_first_seen_ip(self, event: dict) -> list[dict]:
        ip, ts = event["ip"], event["timestamp"]
        if self.store.ip_has_success_ever_before(ip, ts):
            return []
        # only meaningful after the system has some history
        if self.store.stats()["total_events"] < 20:
            return []
        return [_alert(
            ts, "first_seen_ip", "low",
            "دخول ناجح من عنوان جديد",
            "Successful login from a new IP",
            f"أول دخول ناجح مسجل من {ip} للمستخدم {event.get('user')}. "
            "تأكد أنه جهاز معروف.",
            f"First recorded successful login from {ip} for {event.get('user')}. "
            "Verify it is a known device.",
            ip=ip, user=event.get("user"),
        )]

    def _check_unusual_hours(self, event: dict) -> list[dict]:
        ts = event["timestamp"]
        if ts.hour not in UNUSUAL_HOURS:
            return []
        return [_alert(
            ts, "unusual_hours", "medium",
            "دخول في وقت غير معتاد",
            "Login at an unusual hour",
            f"دخول ناجح للمستخدم {event.get('user')} من {event.get('ip')} "
            f"الساعة {ts.strftime('%H:%M')}. الدخول ليلًا مؤشر شائع على اختراق.",
            f"Successful login for {event.get('user')} from {event.get('ip')} "
            f"at {ts.strftime('%H:%M')}. Off-hours logins are a common breach indicator.",
            ip=event.get("ip"), user=event.get("user"),
        )]
