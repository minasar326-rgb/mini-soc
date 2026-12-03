"""Detection rules. Each rule inspects a normalized event plus recent history
from the Store and returns alert dicts to raise.

Alert dict:
    timestamp, rule, severity, title_ar, title_en,
    description_ar, description_en, ip, user, evidence
    (evidence.mitre carries the MITRE ATT&CK technique id)

Rule coverage (MITRE ATT&CK):
    ssh_brute_force            T1110.001  password guessing
    password_spray             T1110.003  password spraying
    user_enumeration           T1087.001  account discovery
    max_auth_attempts          T1110.001
    connection_flood           T1046      network service scanning
    scanner_probe              T1046
    breach_after_brute_force   T1078      valid accounts
    first_seen_ip              T1078
    unusual_hours              T1078
    concurrent_account_use     T1078
    beacon_like_logins         T1078      automated/scheduled access pattern
    root_login_attempt         T1110.001
    sudo_brute                 T1548.003  abuse elevation control
    suspicious_sudo            T1059/T1105/T1003/T1070/T1136 (per pattern)
    account_created            T1136.001  create local account
    account_modified_privgroup T1078/T1548
    account_deleted            T1070.006? defensive: T1136 (cleanup)
    password_changed_other     T1098      account manipulation
    su_to_root                 T1548.003
    su_brute                   T1110.001
    cron_modified              T1053.003  scheduled task/cron
"""

from __future__ import annotations

import re
from datetime import datetime, timedelta

# --- tunables ---
BRUTE_FORCE_THRESHOLD = 5          # failed logins
BRUTE_FORCE_WINDOW = timedelta(minutes=5)
INVALID_USER_THRESHOLD = 3         # distinct usernames probed
INVALID_USER_WINDOW = timedelta(minutes=5)
SUCCESS_AFTER_ATTACK_WINDOW = timedelta(minutes=15)
UNUSUAL_HOURS = range(0, 5)        # 00:00 - 04:59 local
BRUTE_FORCE_COOLDOWN = timedelta(minutes=10)

SPRAY_USER_THRESHOLD = 8           # distinct users, few tries each
SPRAY_MAX_TRIES_PER_USER = 2
SPRAY_WINDOW = timedelta(minutes=10)

FLOOD_THRESHOLD = 20               # raw ssh connections
FLOOD_WINDOW = timedelta(minutes=2)
PROBE_THRESHOLD = 3                # "no identification string" probes
PROBE_WINDOW = timedelta(minutes=5)
SU_FAIL_THRESHOLD = 3
SU_FAIL_WINDOW = timedelta(minutes=10)
CONCURRENT_WINDOW = timedelta(minutes=15)
GENERIC_COOLDOWN = timedelta(minutes=15)

# --- suspicious sudo command patterns -------------------------------------
# (regex, class key, severity, MITRE, title_en, title_ar, advice_en, advice_ar)
SUSPICIOUS_SUDO_PATTERNS = [
    (r"\bnc\b[^|]*-e\b|\bncat\b[^|]*-e\b|bash\s+-i\b|/dev/tcp/|\bmkfifo\b",
     "reverse_shell", "critical", "T1059",
     "Reverse-shell pattern in sudo command",
     "نمط reverse shell في أمر sudo",
     "The command builds a reverse shell. The account is almost certainly "
     "compromised: isolate the machine NOW, keep it powered for forensics.",
     "الأمر بيبني اتصال عكسي (reverse shell). الحساب شبه مؤكد مخترق: "
     "افصل الجهاز عن الشبكة فورًا وسيّبه شغال للتحقيق الجنائي."),
    (r"curl\s[^|]*\|\s*(sudo\s+)?(ba)?sh\b|wget\s[^|]*\|\s*(sudo\s+)?(ba)?sh\b|"
     r"curl\s+https?://\S+\s+(-o|-O)\s+/tmp|wget\s+https?://\S+\s+(-O|-o)\s+/tmp",
     "download_execute", "high", "T1105",
     "Download-and-execute pattern",
     "تحميل وتنفيذ سكربت من الإنترنت",
     "Downloading a script from the internet and running it is the classic "
     "malware dropper move. Fetch the URL and the saved file and analyze them.",
     "تحميل سكربت من النت وتشغيله هو أسلوب زرع البرمجيات الخبيثة الشهير. "
     "حمّل الرابط والملف المحفوظ وحللهم."),
    (r"/etc/shadow|/etc/passwd|\bunshadow\b|\bhashdump\b|/etc/security/opasswd",
     "credential_access", "high", "T1003.008",
     "Credential file access",
     "الوصول لملفات كلمات المرور",
     "Reading /etc/shadow is credential harvesting. Check WHY this ran; "
     "rotate passwords if unexplained.",
     "قراءة /etc/shadow يعني سرقة بصمات كلمات المرور. اعرف ليه الأمر ده اتنفذ؛ "
     "غيّر كلمات المرور لو مفيش تفسير."),
    (r"history\s+-c|HISTFILE|\.bash_history|rm\s+-[rf]+\s+[^ ]*var/log|"
     r">\s*/var/log/|truncate\s.*log",
     "defense_evasion", "high", "T1070.002",
     "Log/history wiping attempt",
     "محاولة مسح السجلات أو الهيستوري",
     "Someone is erasing their tracks (history/logs). Treat as hostile: "
     "preserve logs before they disappear, check for tampering.",
     "في حد بيمسح آثاره (الهيستوري/السجلات). اعتبره هجوم: "
     "انسخ السجلات قبل ما تختفي وراجع العبث."),
    (r"\buseradd\b|\badduser\b|\bvisudo\b|/etc/sudoers|\bcrontab\b|"
     r"chmod\s+u\+s|chmod\s+4755|chmod\s+4777",
     "persistence", "high", "T1136/T1053",
     "Persistence mechanism via sudo",
     "إنشاء ثغرة دائمة عبر sudo",
     "Creating users, editing sudoers, installing cron jobs or setting SUID "
     "bits are persistence techniques. Verify this was an authorized admin action.",
     "إنشاء مستخدمين أو تعديل sudoers أو تركيب cron أو صلاحيات SUID كلها "
     "تقنيات تثبيت وجود. اتأكد إن ده تصرف مدير نظام مصرّح له."),
    (r"COMMAND=(?:/usr)?/bin/(ba|da|z)?sh\s*$|COMMAND=(?:/usr)?/bin/su\s*$",
     "root_shell", "medium", "T1548.003",
     "Interactive root shell via sudo",
     "شيل root تفاعلي عبر sudo",
     "An interactive root shell bypasses per-command logging. Prefer audited, "
     "single-purpose sudo commands.",
     "الشيل التفاعلي بيتجاوز تسجيل الأوامر واحد واحد. الأفضل أوامر sudo "
     "محددة الغرض ومتسجلة."),
]

PRIV_GROUPS = {"sudo", "wheel", "admin", "root", "adm"}


def _alert(ts: datetime, rule: str, severity: str,
           title_ar: str, title_en: str,
           desc_ar: str, desc_en: str,
           ip=None, user=None, evidence=None, mitre=None) -> dict:
    ev = dict(evidence or {})
    if mitre:
        ev["mitre"] = mitre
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
        "evidence": ev,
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
        self._cooldowns: dict[tuple, datetime] = {}    # (rule, key) -> last alert ts

    def _cooled_down(self, rule: str, key: str, ts: datetime,
                     window: timedelta = GENERIC_COOLDOWN) -> bool:
        """True if this (rule, key) may alert now; refreshes the cooldown."""
        last = self._cooldowns.get((rule, key))
        if last and ts - last < window:
            return False
        self._cooldowns[(rule, key)] = ts
        return True

    def evaluate(self, event: dict) -> list[dict]:
        """Called AFTER the event has been stored. Returns alerts to raise."""
        alerts = []
        etype = event["event_type"]
        ip = event.get("ip")
        ts = event["timestamp"]

        if etype in ("login_failed", "invalid_user") and ip:
            alerts.extend(self._check_brute_force(event))
            alerts.extend(self._check_password_spray(event))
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
                    ip=ip, user="root", mitre="T1110.001",
                    evidence={"raw": event.get("raw", "")[:300]},
                ))

        elif etype == "login_success" and ip:
            alerts.extend(self._check_success_after_attack(event))
            alerts.extend(self._check_first_seen_ip(event))
            alerts.extend(self._check_unusual_hours(event))
            alerts.extend(self._check_concurrent_use(event))
            alerts.extend(self._check_beacon_logins(event))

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
                    user=event.get("user"), mitre="T1548.003",
                    evidence={"raw": event.get("raw", "")[:300]},
                ))

        elif etype == "sudo_command":
            alerts.extend(self._check_suspicious_sudo(event))

        elif etype == "max_auth_exceeded" and ip:
            if self._cooled_down("max_auth", ip, ts):
                alerts.append(_alert(
                    ts, "max_auth_attempts", "high",
                    "تجاوز الحد الأقصى لمحاولات الدخول",
                    "Max authentication attempts exceeded",
                    f"العنوان {ip} استنفد كل محاولات تسجيل الدخول المسموحة لدى sshd "
                    "في جلسة واحدة - سلوك أدوات التخمين الآلية (hydra/metasploit).",
                    f"{ip} exhausted sshd's per-session authentication limit - "
                    "the signature of automated password tools (hydra/metasploit).",
                    ip=ip, mitre="T1110.001",
                    evidence={"raw": event.get("raw", "")[:300]},
                ))

        elif etype == "ssh_connection" and ip:
            alerts.extend(self._check_connection_flood(event))

        elif etype == "scanner_probe" and ip:
            alerts.extend(self._check_scanner_probe(event))

        elif etype == "account_created":
            alerts.append(_alert(
                ts, "account_created", "high",
                "إنشاء حساب مستخدم جديد",
                "New user account created",
                f"اتعمل حساب جديد باسم '{event.get('user')}' على الجهاز. "
                "إنشاء حسابات تقنية كلاسيكية للثبات بعد الاختراق - "
                "اتأكد إن ده قرار مدير النظام (راجع /etc/passwd و/auth.log).",
                f"A new account '{event.get('user')}' was created on the host. "
                "Account creation is a classic post-breach persistence move - "
                "confirm it was the administrator (review /etc/passwd and auth.log).",
                user=event.get("user"), mitre="T1136.001",
                evidence={"raw": event.get("raw", "")[:300]},
            ))

        elif etype == "account_modified":
            group = (event.get("details") or {}).get("group", "")
            if group in PRIV_GROUPS:
                alerts.append(_alert(
                    ts, "account_modified_privgroup", "critical",
                    "إضافة مستخدم لمجموعة صلاحيات عليا",
                    "User added to a privileged group",
                    f"المستخدم '{event.get('user')}' اتضاف لمجموعة '{group}' - "
                    "ده بيديله صلاحيات root فعلية. لو مش أنت اللي عملتها، "
                    "الجهاز مخترق: احذفه من المجموعة فورًا وراجع من فعلها.",
                    f"User '{event.get('user')}' was added to group '{group}' - "
                    "this grants effective root privileges. If you did not do "
                    "this, the host is compromised: remove them now and audit "
                    "who ran usermod.",
                    user=event.get("user"), mitre="T1078/T1548",
                    evidence={"raw": event.get("raw", "")[:300], "group": group},
                ))
            else:
                alerts.append(_alert(
                    ts, "account_modified", "low",
                    "تعديل مجموعات مستخدم",
                    "User group membership changed",
                    f"المستخدم '{event.get('user')}' اتضاف لمجموعة '{group}'.",
                    f"User '{event.get('user')}' was added to group '{group}'.",
                    user=event.get("user"), mitre="T1098",
                    evidence={"raw": event.get("raw", "")[:300], "group": group},
                ))

        elif etype == "account_deleted":
            alerts.append(_alert(
                ts, "account_deleted", "medium",
                "حذف حساب مستخدم",
                "User account deleted",
                f"اتمسح الحساب '{event.get('user')}'. حذف الحسابات ممكن يكون "
                "تغطية على اختراق أو إجراء إداري طبيعي - اتأكد.",
                f"Account '{event.get('user')}' was deleted. Deletion can be "
                "attacker cleanup or normal admin work - verify.",
                user=event.get("user"), mitre="T1136",
                evidence={"raw": event.get("raw", "")[:300]},
            ))

        elif etype == "password_changed":
            by = (event.get("details") or {}).get("by", "")
            user = event.get("user")
            if by and user and by != user:
                alerts.append(_alert(
                    ts, "password_changed_other", "medium",
                    "تغيير كلمة مرور حساب آخر",
                    "Password changed for another account",
                    f"'{by}' غيّر كلمة مرور '{user}'. تغيير كلمات مرور حسابات "
                    "تانية مؤشر على السيطرة على الحسابات (أو أمر root طبيعي).",
                    f"'{by}' changed the password of '{user}'. Changing other "
                    "accounts' passwords is an account-takeover indicator "
                    "(or normal root work).",
                    user=user, mitre="T1098",
                    evidence={"raw": event.get("raw", "")[:300], "changed_by": by},
                ))

        elif etype == "su_failed":
            since = ts - SU_FAIL_WINDOW
            n = self.store.count_events_since(("su_failed",), None, since)
            if n >= SU_FAIL_THRESHOLD and self._cooled_down(
                    "su_brute", event.get("user") or "?", ts):
                alerts.append(_alert(
                    ts, "su_brute", "medium",
                    "محاولات su فاشلة متكررة",
                    "Repeated failed su attempts",
                    f"{n} محاولة su فاشلة خلال {int(SU_FAIL_WINDOW.total_seconds()//60)} "
                    f"دقائق (آخرها للمستخدم {event.get('user')}). "
                    "حد بيحاول يوصل لحساب root من جلسة داخلية.",
                    f"{n} failed su attempts within "
                    f"{int(SU_FAIL_WINDOW.total_seconds()//60)} minutes "
                    f"(latest target: {event.get('user')}). Someone is trying to "
                    "reach root from an internal session.",
                    user=event.get("user"), mitre="T1110.001",
                    evidence={"raw": event.get("raw", "")[:300]},
                ))

        elif etype == "su_success":
            user = event.get("user")
            if user == "root" and self._cooled_down(
                    "su_root", (event.get("details") or {}).get("by", "?"), ts,
                    timedelta(minutes=60)):
                alerts.append(_alert(
                    ts, "su_to_root", "medium",
                    "ترقية صلاحيات إلى root عبر su",
                    "Privilege escalation to root via su",
                    f"'{(event.get('details') or {}).get('by')}' وصل لحساب root "
                    "باستخدام su. اتأكد إنه شخص مصرّح له وإن الجلسة متوقعة.",
                    f"'{(event.get('details') or {}).get('by')}' became root via "
                    "su. Confirm this is an authorized person and an expected "
                    "session.",
                    user="root", mitre="T1548.003",
                    evidence={"raw": event.get("raw", "")[:300]},
                ))

        elif etype == "cron_modified":
            alerts.append(_alert(
                ts, "cron_modified", "medium",
                "تعديل جدولة مهام (crontab)",
                "Crontab modified",
                f"المستخدم {event.get('user')} عدّل الـ crontab بتاع "
                f"{(event.get('details') or {}).get('for_user')}. "
                "الـ cron طريقة شائعة لتثبيت الوجود بعد الاختراق - راجع المحتوى: "
                "crontab -l -u USER.",
                f"User {event.get('user')} modified the crontab of "
                f"{(event.get('details') or {}).get('for_user')}. Cron is a "
                "common persistence channel after a breach - review with: "
                "crontab -l -u USER.",
                user=event.get("user"), mitre="T1053.003",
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
            ip=ip, mitre="T1110.001",
            evidence={"failed_count": count, "users": users[:20]},
        )]

    def _check_password_spray(self, event: dict) -> list[dict]:
        """Many distinct accounts, one or two tries each: spraying, not hammering."""
        ip, ts = event["ip"], event["timestamp"]
        since = ts - SPRAY_WINDOW
        per_user = self.store.user_fail_counts_since(ip, since)
        sprayed = {u: c for u, c in per_user.items() if c <= SPRAY_MAX_TRIES_PER_USER}
        if len(sprayed) < SPRAY_USER_THRESHOLD:
            return []
        if not self._cooled_down("password_spray", ip, ts):
            return []
        return [_alert(
            ts, "password_spray", "high",
            "هجوم رش كلمات المرور (Password Spraying)",
            "Password spraying attack",
            f"العنوان {ip} جرّب {len(sprayed)} حسابًا مختلفًا بمحاولة أو اثنتين "
            f"لكل حساب ({', '.join(sorted(sprayed)[:12])}). ده نمط Password "
            "Spraying: كلمة مرور واحدة شائعة على حسابات كتير لتفادي القفل. "
            "احظر العنوان وراجع الحسابات المستهدفة.",
            f"{ip} tried {len(sprayed)} distinct accounts with only 1-2 "
            f"attempts each ({', '.join(sorted(sprayed)[:12])}). This is "
            "password spraying: one common password across many accounts to "
            "dodge lockouts. Block the IP and review the targeted accounts.",
            ip=ip, mitre="T1110.003",
            evidence={"sprayed_users": sorted(sprayed)[:40]},
        )]

    def _check_connection_flood(self, event: dict) -> list[dict]:
        ip, ts = event["ip"], event["timestamp"]
        since = ts - FLOOD_WINDOW
        n = self.store.count_events_since(("ssh_connection",), ip, since)
        if n < FLOOD_THRESHOLD:
            return []
        if not self._cooled_down("connection_flood", ip, ts):
            return []
        return [_alert(
            ts, "connection_flood", "medium",
            "فيض اتصالات SSH (فحص آلي)",
            "SSH connection flood (automated scan)",
            f"{n} اتصال SSH خام من {ip} خلال "
            f"{int(FLOOD_WINDOW.total_seconds()//60)} دقيقة بدون إتمام دخول - "
            "سلوك أدوات الفحص والتخمين الآلي.",
            f"{n} raw SSH connections from {ip} within "
            f"{int(FLOOD_WINDOW.total_seconds()//60)} minutes without completing "
            "logins - automated scanning/hammering behavior.",
            ip=ip, mitre="T1046",
            evidence={"connection_count": n},
        )]

    def _check_scanner_probe(self, event: dict) -> list[dict]:
        ip, ts = event["ip"], event["timestamp"]
        since = ts - PROBE_WINDOW
        n = self.store.count_events_since(("scanner_probe",), ip, since)
        if n < PROBE_THRESHOLD:
            return []
        if not self._cooled_down("scanner_probe", ip, ts):
            return []
        return [_alert(
            ts, "scanner_probe", "low",
            "جس نبض من أداة فحص",
            "Scanner tool probing",
            f"{n} اتصالات من {ip} قفلت قبل ما تبعت تعريف البروتوكول - "
            "نمط أدوات الفحص الجماعي (masscan/zgrab وشبابهم) بيلمسوا السيرفر.",
            f"{n} connections from {ip} closed before sending any protocol "
            "identification - mass-scanning tools (masscan/zgrab and friends) "
            "touching the server.",
            ip=ip, mitre="T1046",
            evidence={"probe_count": n},
        )]

    def _check_suspicious_sudo(self, event: dict) -> list[dict]:
        cmd = (event.get("details") or {}).get("command", "")
        if not cmd:
            return []
        out = []
        for pattern, cls, sev, mitre, t_en, t_ar, a_en, a_ar in SUSPICIOUS_SUDO_PATTERNS:
            if re.search(pattern, cmd):
                out.append(_alert(
                    event["timestamp"], "suspicious_sudo", sev,
                    f"{t_ar}: {event.get('user')}",
                    f"{t_en}: {event.get('user')}",
                    f"{a_ar}\nالأمر: {cmd[:200]}",
                    f"{a_en}\nCommand: {cmd[:200]}",
                    user=event.get("user"), mitre=mitre,
                    evidence={"command": cmd[:500], "class": cls},
                ))
        return out

    def _check_concurrent_use(self, event: dict) -> list[dict]:
        """Same account logging in from two different IPs in a short window."""
        user, ip, ts = event.get("user"), event["ip"], event["timestamp"]
        if not user:
            return []
        since = ts - CONCURRENT_WINDOW
        others = self.store.distinct_ips_for_user_success_since(user, since) - {ip}
        if not others:
            return []
        if not self._cooled_down("concurrent_use", user, ts):
            return []
        return [_alert(
            ts, "concurrent_account_use", "medium",
            "نفس الحساب من عنوانين مختلفين",
            "Same account used from two IPs",
            f"الحساب {user} دخل بنجاح من {ip} وأيضًا من "
            f"{', '.join(sorted(others))} خلال "
            f"{int(CONCURRENT_WINDOW.total_seconds()//60)} دقيقة. "
            "لو المستخدم مش مسافر، غالبًا كلمة المرور اتسربت.",
            f"Account {user} logged in from {ip} and also from "
            f"{', '.join(sorted(others))} within "
            f"{int(CONCURRENT_WINDOW.total_seconds()//60)} minutes. Unless the "
            "user is traveling, the password is likely leaked.",
            ip=ip, user=user, mitre="T1078",
            evidence={"other_ips": sorted(others)},
        )]

    def _check_beacon_logins(self, event: dict) -> list[dict]:
        """Successful logins at near-perfect regular intervals = automation."""
        user, ip, ts = event.get("user"), event["ip"], event["timestamp"]
        if not user:
            return []
        times = self.store.success_times(user, ip, limit=6)
        if len(times) < 5:
            return []
        times = sorted(times)
        intervals = [(times[i + 1] - times[i]).total_seconds()
                     for i in range(len(times) - 1)][-4:]
        mean = sum(intervals) / len(intervals)
        if mean < 60:  # sub-minute logins are bursts, not beacons
            return []
        var = sum((x - mean) ** 2 for x in intervals) / len(intervals)
        if mean > 0 and (var ** 0.5) / mean < 0.15:
            if not self._cooled_down("beacon_login", f"{user}@{ip}", ts,
                                     timedelta(hours=6)):
                return []
            return [_alert(
                ts, "beacon_like_logins", "low",
                "دخول آلي بفواصل منتظمة",
                "Automated regular-interval logins",
                f"الحساب {user} من {ip} بيدخل كل ~{int(mean//60)} دقيقة بدقة "
                "آلية. غالبًا سكربت مجدول (cron) - ولو مش متوقع، ممكن يكون "
                "قناة اتصال دورية لبرمجية خبيثة.",
                f"Account {user} from {ip} logs in every ~{int(mean//60)} "
                "minutes with machine precision. Usually a scheduled script "
                "(cron) - but if unexpected, it can be a periodic malware "
                "check-in channel.",
                ip=ip, user=user, mitre="T1078",
                evidence={"interval_seconds": int(mean)},
            )]
        return []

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
            ip=ip, mitre="T1087.001",
            evidence={"usernames": sorted(users)[:30]},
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
            ip=ip, user=event.get("user"), mitre="T1078",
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
            ip=ip, user=event.get("user"), mitre="T1078",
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
            ip=event.get("ip"), user=event.get("user"), mitre="T1078",
        )]
