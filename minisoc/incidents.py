"""Incident correlation: turns raw alerts + events into analyst-ready
incident cards, one per attacking IP, with a verdict, MITRE techniques,
recommended actions and a merged timeline.

Used by the HTML report and the dashboard (/api/incidents).
"""

from __future__ import annotations

import json
from datetime import datetime

SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

# rule -> (verdict fragment EN, verdict fragment AR, recommended actions EN/AR)
_RULE_ACTIONS = {
    "ssh_brute_force": (
        "Block the source IP at the firewall (iptables/fail2ban), then review "
        "every account it targeted.",
        "احظر العنوان من الفايروول (iptables/fail2ban) وراجع كل الحسابات المستهدفة."),
    "password_spray": (
        "Block the IP, then force password resets on the sprayed accounts and "
        "enforce a strong-password policy.",
        "احظر العنوان وأعد تعيين كلمات مرور الحسابات المرشوشة وفعّل سياسة كلمات مرور قوية."),
    "breach_after_brute_force": (
        "BREACH: rotate the compromised account's password NOW, kill its "
        "sessions (pkill -u USER), review `last`, check ~/.ssh/authorized_keys, "
        "bash history and recent file changes.",
        "اختراق: غيّر كلمة مرور الحساب المخترق فورًا، اقتل جلساته (pkill -u USER)، "
        "راجع `last` وملف ~/.ssh/authorized_keys والهيستوري وتغييرات الملفات الأخيرة."),
    "root_login_attempt": (
        "Disable direct root SSH login: PermitRootLogin no in sshd_config.",
        "عطّل دخول root المباشر: PermitRootLogin no في sshd_config."),
    "max_auth_attempts": (
        "Lower MaxAuthTries in sshd_config and consider key-only auth "
        "(PasswordAuthentication no).",
        "قلّل MaxAuthTries في sshd_config وفعّل الدخول بالمفاتيح فقط."),
    "connection_flood": (
        "Rate-limit or block the scanning IP; consider moving SSH off port 22 "
        "or behind a VPN.",
        "حدّد معدل أو احظر العنوان الماسح؛ فكّر في تغيير بورت SSH أو وضعه خلف VPN."),
    "user_enumeration": (
        "Enumeration usually precedes brute force - watch this IP and ensure "
        "no weak passwords exist.",
        "التعداد عادة يسبق التخمين - راقب العنوان وتأكد من عدم وجود كلمات مرور ضعيفة."),
    "account_created": (
        "Verify the new account is legitimate; otherwise delete it and audit "
        "who created it (auth.log).",
        "تأكد أن الحساب الجديد شرعي؛ وإلا احذفه وراجع من أنشأه (auth.log)."),
    "account_modified_privgroup": (
        "PRIVILEGE ESCALATION: remove the user from the privileged group and "
        "audit usermod/sudo usage immediately.",
        "رفع صلاحيات: احذف المستخدم من المجموعة فورًا وراجع استخدام usermod/sudo."),
    "suspicious_sudo": (
        "Review the full sudo command, the user who ran it and the files it "
        "touched; unexplained patterns mean a compromised account.",
        "راجع أمر sudo كاملًا والمستخدم والملفات المتأثرة؛ الأنماط غير المفسرة تعني حسابًا مخترقًا."),
    "cron_modified": (
        "Inspect the crontab content: crontab -l -u USER.",
        "راجع محتوى الـ crontab: crontab -l -u USER."),
    "concurrent_account_use": (
        "Confirm the user is not sharing credentials; reset the password if "
        "the second location is unknown.",
        "تأكد أن المستخدم لا يشارك بياناته؛ أعد تعيين كلمة المرور لو الموقع الثاني مجهول."),
}

ATTACK_TYPES = {"login_failed", "invalid_user", "max_auth_exceeded",
                "scanner_probe", "ssh_connection"}


def _parse_ts(s: str) -> datetime | None:
    try:
        return datetime.strptime(s, "%Y-%m-%d %H:%M:%S")
    except (ValueError, TypeError):
        return None


def build_incidents(store, max_incidents: int = 20) -> list[dict]:
    """Correlate alerts and events per source IP into incident cards."""
    alerts = store.recent_alerts(1000)
    by_ip: dict[str, list[dict]] = {}
    for a in alerts:
        if a.get("ip"):
            by_ip.setdefault(a["ip"], []).append(a)

    incidents = []
    for ip, ip_alerts in by_ip.items():
        events = store.events_for_ip(ip)
        fails = [e for e in events if e["event_type"] in
                 ("login_failed", "invalid_user")]
        successes = [e for e in events if e["event_type"] == "login_success"]
        targeted = sorted({e["user"] for e in fails if e.get("user")})
        rules = sorted({a["rule"] for a in ip_alerts})
        techniques = set()
        for a in ip_alerts:
            ev = a.get("evidence")
            if isinstance(ev, str):
                try:
                    ev = json.loads(ev or "{}")
                except ValueError:
                    ev = {}
            if isinstance(ev, dict) and ev.get("mitre"):
                techniques.add(ev["mitre"])
        techniques = sorted(techniques)
        worst = max((SEV_RANK.get(a["severity"], 0) for a in ip_alerts), default=0)
        worst_sev = {v: k for k, v in SEV_RANK.items()}[worst] if worst else "low"
        breached = bool(successes) and any(
            r in rules for r in ("breach_after_brute_force", "ssh_brute_force"))

        if breached:
            verdict_en = "Confirmed breach path"
            verdict_ar = "مسار اختراق مؤكد"
        elif "ssh_brute_force" in rules or "password_spray" in rules:
            verdict_en = "Active password attack"
            verdict_ar = "هجوم كلمات مرور نشط"
        elif any(r in rules for r in ("connection_flood", "scanner_probe",
                                      "user_enumeration")):
            verdict_en = "Reconnaissance / scanning"
            verdict_ar = "استطلاع وفحص"
        else:
            verdict_en = "Suspicious activity"
            verdict_ar = "نشاط مشبوه"

        actions = []
        for r in rules:
            if r in _RULE_ACTIONS:
                actions.append({"en": _RULE_ACTIONS[r][0], "ar": _RULE_ACTIONS[r][1]})

        # merged timeline: events + alert markers, oldest first
        timeline = []
        for e in events:
            timeline.append({
                "ts": e["ts"],
                "kind": "event",
                "type": e["event_type"],
                "user": e.get("user"),
                "text": e.get("raw", "")[:200],
            })
        for a in ip_alerts:
            timeline.append({
                "ts": a["ts"],
                "kind": "alert",
                "type": a["rule"],
                "severity": a["severity"],
                "text": a["title_en"] + " | " + a["title_ar"],
            })
        timeline.sort(key=lambda x: x["ts"])

        incidents.append({
            "ip": ip,
            "alert_count": len(ip_alerts),
            "failed_logins": len(fails),
            "successful_logins": len(successes),
            "targeted_users": targeted[:20],
            "rules": rules,
            "techniques": techniques,
            "severity": worst_sev,
            "verdict_en": verdict_en,
            "verdict_ar": verdict_ar,
            "first_seen": events[0]["ts"] if events else ip_alerts[0]["ts"],
            "last_seen": events[-1]["ts"] if events else ip_alerts[-1]["ts"],
            "actions": actions,
            "timeline": timeline[-60:],   # cap for payload size
        })

    incidents.sort(key=lambda i: (-SEV_RANK.get(i["severity"], 0),
                                  -i["alert_count"]))
    return incidents[:max_incidents]


def account_incidents(store) -> list[dict]:
    """Local (no-IP) incidents: account lifecycle + privilege events."""
    out = []
    for a in store.recent_alerts(500):
        if a.get("ip"):
            continue
        ev = a.get("evidence")
        if isinstance(ev, str):
            try:
                ev = json.loads(ev or "{}")
            except ValueError:
                ev = {}
        out.append({
            "ts": a["ts"], "rule": a["rule"], "severity": a["severity"],
            "user": a.get("user"), "title_en": a["title_en"],
            "title_ar": a["title_ar"], "description_en": a["description_en"],
            "description_ar": a["description_ar"],
            "mitre": (ev or {}).get("mitre"),
        })
    return out[:50]
