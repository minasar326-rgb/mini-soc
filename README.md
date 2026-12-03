# ⛨ Mini SOC — مركز عمليات أمن مصغّر

> نظام مراقبة أمني خفيف يشتغل محليًا على كالي/لينكس: يراقب محاولات تسجيل الدخول، يكشف هجمات تخمين كلمات المرور (Brute Force)، يسجّل الأحداث الأمنية، يطلق تنبيهات، ويعرض كل حاجة على لوحة تحكم مباشرة في المتصفح. **بدون أي مكتبات خارجية — بايثون خام فقط.**

![Dashboard](docs/screenshot-dashboard.png)

---

## 🖱️ التحميل والتشغيل بدبل كليك (أسهل طريقة)

1. نزّل النسخة المناسبة من صفحة [Releases](https://github.com/minasar326-rgb/mini-soc/releases):
   - **كالي / لينكس**: الملف `minisoc-linux`
   - **ويندوز**: الملف `minisoc-windows.exe`
2. شغّله:
   - ويندوز: دبل كليك على `minisoc-windows.exe`
   - لينكس/كالي: `chmod +x minisoc-linux` مرة واحدة، وبعدين `./minisoc-linux`
3. هيتفتحلك المتصفح على لوحة المراقبة تلقائيًا (والمراقبة الحية بتبدأ لوحدها لو فيه سجل دخول على الجهاز زي `/var/log/auth.log`، وعلى كالي ممكن تحتاج `sudo`).
4. عايز تشوف النظام وهو بيكتشف هجوم من غير ما حد يهاجمك؟ دوس زرار **تشغيل هجوم تجريبي** فوق (بيانات وهمية 100%)، و**مسح البيانات** يرجّعها فاضية.

## 🖱️ Download and double-click (easiest)

1. Download from [Releases](https://github.com/minasar326-rgb/mini-soc/releases): `minisoc-linux` (Kali/Linux) or `minisoc-windows.exe` (Windows).
2. Windows: double-click. Linux: `chmod +x minisoc-linux` once, then `./minisoc-linux`.
3. Your browser opens the live dashboard. Real monitoring starts automatically when a readable auth log exists (e.g. `/var/log/auth.log`; on Kali you may need `sudo`).
4. Press **Run demo attack** to watch a fully synthetic attack get detected; **Clear data** empties the database.
Running with no arguments starts this app mode; all CLI commands (`monitor`, `start`, `demo`, ...) still work.

---

## 🇸🇦 العربية

### الفكرة

أي سيرفر عليه SSH مفتوح على الإنترنت بيتعرض لهجمات تخمين يوميًا. Mini SOC بيراقب سجلات الدخول (`/var/log/auth.log`) في الوقت الحقيقي، وبيطبّق قواعد كشف زي اللي بتشتغل بيها مراكز العمليات الأمنية الحقيقية، وبيطلّع تنبيهات مصنّفة حسب الخطورة مع لوحة تحكم شيك.

### ماذا يكشف؟

| القاعدة | الخطورة | الوصف |
|---|---|---|
| `ssh_brute_force` | 🔴 حرج | 5+ محاولات دخول فاشلة من نفس العنوان خلال 5 دقائق |
| `breach_after_brute_force` | 🔴 حرج | دخول **ناجح** من عنوان كان بيهاجم قبلها مباشرة = اشتباه اختراق |
| `root_login_attempt` | 🟠 عالٍ | أي محاولة دخول فاشلة لحساب root عبر SSH |
| `user_enumeration` | 🟡 متوسط | عنوان واحد يجرّب 3+ أسماء مستخدمين غير موجودة |
| `sudo_brute` | 🟡 متوسط | محاولات sudo فاشلة متكررة (محاولة رفع صلاحيات) |
| `unusual_hours` | 🟡 متوسط | دخول ناجح بين 12 و 5 الفجر |
| `first_seen_ip` | 🔵 منخفض | أول دخول ناجح من عنوان IP جديد لم يسبق رؤيته |

### قواعد التحليل العميق (v1.2.0)

| القاعدة | الخطورة | الوصف |
|---|---|---|
| `password_spray` | 🟠 عالٍ | عنوان واحد يجرّب حسابات كتير بمحاولة أو اتنين لكل حساب (رش كلمات مرور للالتفاف على القفل) |
| `connection_flood` | 🟡 متوسط | 20+ اتصال SSH خام من نفس العنوان في 10 دقائق (فحص/استطلاع) |
| `scanner_probe` | 🟡 متوسط | بانرات ماسحات آلي (masscan/zgrab/nmap) أو اتصال من غير تعريف |
| `max_auth_attempts` | 🟠 عالٍ | استنزاف كل محاولات التوثيق المتاحة في الجلسة |
| `suspicious_sudo` | 🔴/🟠 | أوامر sudo خطيرة: reverse shell، تحميل وتنفيذ سكربت، قراءة بيانات اعتماد، إخفاء أدلة، persistence، شل root |
| `account_created` | 🟡 متوسط | إنشاء حساب جديد (نقطة persistence محتملة) |
| `account_modified_privgroup` | 🔴 حرج | إضافة حساب لمجموعة sudo/wheel/admin |
| `account_deleted` | 🟡 متوسط | حذف حساب (محو آثار محتمل) |
| `password_changed_other` | 🟠 عالٍ | تغيير كلمة مرور حساب آخر (الاستيلاء على حساب) |
| `su_brute` | 🟠 عالٍ | 3+ محاولات su فاشلة خلال 5 دقائق |
| `su_to_root` | 🟡 متوسط | نجاح su لحساب root |
| `cron_modified` | 🟡 متوسط | تعديل جدولة cron (آلية persistence كلاسيكية) |
| `concurrent_account_use` | 🟠 عالٍ | نفس الحساب يدخل من عنوانين مختلفين خلال نصف ساعة |
| `beacon_like_logins` | 🟡 متوسط | دخول ناجح متكرر بفواصل شبه منتظمة (سلوك beacon) |

كل تنبيه حامل **تصنيف MITRE ATT&CK** (مثل T1110.001، T1078، T1098)، واللوحة والتقرير بيربطوا التنبيهات في **حوادث (Incidents)** مجمعة لكل IP مهاجم: الحكم (مسار اختراق مؤكد / هجوم كلمات مرور نشط / استطلاع / سوء استخدام صلاحيات)، التقنيات المستخدمة، خط زمني مدمج للأحداث، وخطوات الاستجابة المقترحة بالعربي والإنجليزي.

كل تنبيه بيتخزن في قاعدة بيانات SQLite محلية، وبيظهر فورًا في اللوحة، وبيتطبع في الترمينال بألوان حسب الخطورة.

### التشغيل (دقيقة واحدة)

```bash
git clone https://github.com/minasar326-rgb/mini-soc.git
cd mini-soc

# 1) جرّب الوضع التجريبي: سيناريو هجوم كامل وهمي بيملأ اللوحة فورًا
python3 soc.py demo

# 2) افتح لوحة التحكم
python3 soc.py dashboard
```

المتصفح هيفتح تلقائيًا على `http://127.0.0.1:8000` — الواجهة عربية افتراضيًا مع زرار English في الأعلى.

### المراقبة الحقيقية على كالي

```bash
# المراقبة + اللوحة مع بعض (محتاج صلاحية قراءة سجل الدخول)
sudo python3 soc.py start --import-history

# أو مراقبة فقط من غير لوحة
sudo python3 soc.py monitor
```

> **الصلاحيات:** قراءة `/var/log/auth.log` محتاجة `sudo` أو إن يوزرك يكون في مجموعة `adm`:
> ```bash
> sudo usermod -aG adm $USER   # سجّل خروج ودخول بعدها
> python3 soc.py start         # من غير sudo
> ```

عايز تجرب على بيانات حقيقية من غير سيرفر؟ المشروع فيه `sample_auth.log` فيه سيناريو هجوم كامل:

```bash
python3 soc.py monitor --log sample_auth.log --import-history
```

### كل الأوامر

```
python3 soc.py demo [--live] [--dashboard] [--port N]
    سيناريو هجوم تجريبي. --live يعيد تشغيله لحظيًا (~60 ثانية)،
    و --dashboard يفتح اللوحة بعد التعبئة مباشرة.

python3 soc.py monitor [--log PATH] [--import-history]
    مراقبة السجل في الوقت الحقيقي (زي tail -F، بيتحمل تدوير السجلات).
    بدون --log بيدور تلقائيًا على /var/log/auth.log ثم /var/log/secure.
    --import-history يحلل السجل القديم كله الأول.

python3 soc.py start [--log PATH] [--import-history] [--port N]
    المراقبة + لوحة التحكم في أمر واحد.

python3 soc.py dashboard [--port N]
    اللوحة فقط على البيانات المخزنة.

python3 soc.py stats
    ملخص سريع في الترمينال: الأحداث، التنبيهات حسب الخطورة، أعنف المهاجمين.

python3 soc.py export [--out report.html]
    تقرير HTML مستقل (شغل عميل/تحقيق) فيه الملخص والتنبيهات والأحداث.

python3 soc.py clear
    مسح قاعدة البيانات المحلية.

خيارات عامة:
    --db PATH   مكان قاعدة البيانات (افتراضيًا ~/.local/share/minisoc/minisoc.db)
    --version   رقم الإصدار
```

### التنبيهات الخارجية والحظر التلقائي (config.json)

انسخ `config.example.json` إلى `config.json` وعدّل:

```json
{
  "webhook_url": "https://hooks.slack.com/services/XXX",
  "auto_block": false,
  "block_command": "iptables -A INPUT -s {ip} -j DROP",
  "email": {
    "enabled": false,
    "smtp_host": "smtp.gmail.com", "smtp_port": 587,
    "username": "you@gmail.com", "password": "app-password",
    "from": "you@gmail.com", "to": "soc@yourteam.com"
  }
}
```

- **webhook_url** — كل تنبيه يتبعت كـ JSON POST (Slack/Discord/أي مستقبل hooks). ممكن كمان بمتغير البيئة `MINISOC_WEBHOOK`.
- **email** — إيميل لكل تنبيه عبر SMTP.
- **auto_block** ⚠️ — لو `true`، أي IP يعمل Brute Force أو Breach يتحظر تلقائيًا بأمر `block_command`. **خليه مقفول لحد ما تراجع الأمر وتتأكد إنه مناسب لفايروولك** — حظر تلقائي غلط ممكن يقفلك بره جهازك. الأفضل في الإنتاج: fail2ban.

### التشغيل كخدمة دائمة (systemd)

```bash
sudo cp -r . /opt/mini-soc
sudo cp /opt/mini-soc/minisoc.service /etc/systemd/system/
sudo systemctl enable --now minisoc
journalctl -u minisoc -f   # متابعة اللوج
```

### بنية المشروع

```
mini-soc/
├── soc.py                 # نقطة التشغيل (CLI)
├── minisoc/
│   ├── parser.py          # تحليل سطور auth.log (sshd/sudo/PAM، صيغ syslog و ISO)
│   ├── rules.py           # قواعد الكشف السبعة + منع تكرار التنبيهات (cooldown)
│   ├── engine.py          # المحرك: متابعة الملف، تخزين، تقييم القواعد
│   ├── store.py           # قاعدة SQLite: أحداث، تنبيهات، إحصائيات
│   ├── alerter.py         # قنوات التنبيه: ترمينال، webhook، إيميل، حظر تلقائي
│   ├── dashboard.py       # لوحة الويب (http.server + JS خام، تحديث كل ثانيتين)
│   ├── demo.py            # مولّد سيناريو الهجوم التجريبي
│   └── report.py          # مولّد تقرير HTML
├── tests/test_minisoc.py  # 11 اختبار وحدة: المحلل + الكشف الشامل
├── sample_auth.log        # سجل تجريبي فيه هجوم كامل
├── config.example.json    # مثال الإعدادات
├── minisoc.service        # وحدة systemd
└── docs/                  # لقطات الشاشة
```

### الاختبارات

```bash
python3 tests/test_minisoc.py
# 21 اختبار: تغطية المحلل (الأنواع الجديدة من الأحداث) + إن السيناريو التجريبي يطلق كل القواعد
# وإن المحاولات الفاشلة المتفرقة والأوامر العادية ما تعملش إنذارات كاذبة.
```

### الترقية الاحترافية: Wazuh

Mini SOC ممتاز للتعلم ولجهاز واحد. لما تحتاج مراقبة شبكة كاملة، الانتقال الطبيعي هو **Wazuh** (مجاني ومفتوح المصدر): وكلاء على كل جهاز، كشف متقدم، SIEM كامل، تكامل مع VirusTotal و MITRE ATT&CK. كل المفاهيم اللي هنا — قواعد، شدة، تنبيهات، لوحة — موجودة هناك بنفس الشكل، فالانتقال سهل.

### ⚖️ تنبيه قانوني وأخلاقي

راقب **أجهزتك أنت فقط** أو بيئة عندك إذن كتابي صريح بمراقبتها. مراقبة أنظمة الغير بدون إذن جريمة في معظم الدول (وفي مصر قانون مكافحة جرائم تقنية المعلومات 175/2018). الوضع التجريبي كله بيانات مصطنعة وآمن 100%.

---

## 🇬🇧 English

A lightweight, **zero-dependency** Security Operations Center for Linux. It watches authentication logs in real time, detects brute-force attacks and anomalies, raises severity-classified alerts, and shows everything on a live web dashboard (Arabic RTL default, English toggle).

![Dashboard (English)](docs/screenshot-dashboard-en.png)

### Detections

| Rule | Severity | What it catches |
|---|---|---|
| `ssh_brute_force` | Critical | 5+ failed logins from one IP within 5 minutes |
| `breach_after_brute_force` | Critical | A **successful** login from an IP right after its attack wave |
| `root_login_attempt` | High | Failed root SSH logins |
| `user_enumeration` | Medium | One IP probing 3+ non-existent usernames |
| `sudo_brute` | Medium | Repeated failed sudo (privilege-escalation attempts) |
| `unusual_hours` | Medium | Successful logins between 00:00 and 05:00 |
| `first_seen_ip` | Low | First-ever successful login from a new IP |

### Deep-analysis rules (v1.2.0)

| Rule | Severity | What it catches |
|---|---|---|
| `password_spray` | High | One IP trying many accounts, 1-2 attempts each (lockout-dodging) |
| `connection_flood` | Medium | 20+ raw SSH connections from one IP in 10 minutes (recon) |
| `scanner_probe` | Medium | Automated scanner banners (masscan/zgrab/nmap) or banner-less connections |
| `max_auth_attempts` | High | Session exhausting all authentication attempts |
| `suspicious_sudo` | Critical/High | Dangerous sudo: reverse shells, download-and-execute, credential reads, evidence hiding, persistence, root shells |
| `account_created` | Medium | New account creation (possible persistence) |
| `account_modified_privgroup` | Critical | Account added to sudo/wheel/admin |
| `account_deleted` | Medium | Account deletion (possible cover-up) |
| `password_changed_other` | High | Another account's password changed (account takeover) |
| `su_brute` | High | 3+ failed su attempts within 5 minutes |
| `su_to_root` | Medium | Successful su to root |
| `cron_modified` | Medium | Crontab changes (classic persistence) |
| `concurrent_account_use` | High | Same account logged in from two IPs within 30 minutes |
| `beacon_like_logins` | Medium | Regularly-spaced successful logins (beacon behavior) |

Every alert carries a **MITRE ATT&CK technique** (e.g. T1110.001, T1078, T1098), and the dashboard and HTML report correlate alerts into **Incidents** per attacking IP: a verdict (confirmed breach path / active password attack / reconnaissance / privilege abuse), the techniques used, a merged event timeline, and suggested response actions in Arabic and English.

### Quickstart

```bash
git clone https://github.com/minasar326-rgb/mini-soc.git
cd mini-soc
python3 soc.py demo          # seed a full synthetic attack scenario
python3 soc.py dashboard     # open http://127.0.0.1:8000
```

Live monitoring on Kali/Debian:

```bash
sudo python3 soc.py start --import-history
```

(No sudo? Add yourself to the `adm` group: `sudo usermod -aG adm $USER`, then log out/in.)

All commands: `demo`, `monitor`, `start`, `dashboard`, `stats`, `export`, `clear` — each documented in the Arabic section above and via `python3 soc.py <cmd> --help`.

External alerting (webhook POST, SMTP email) and optional auto-blocking are configured in `config.json` (see `config.example.json`). Auto-block is **off by default** — review the block command before enabling.

Run it as a service with the included `minisoc.service` systemd unit. Run the tests with `python3 tests/test_minisoc.py` (11 unit tests).

![HTML report](docs/screenshot-report.png)

### Upgrade path

When you outgrow a single host, move to **Wazuh** (free, open-source SIEM): agents on every machine, deeper rules, VirusTotal and MITRE ATT&CK integration. Every concept here (rules, severity, alerts, dashboard) maps one-to-one.

### Legal

Monitor **only systems you own** or have explicit written permission to monitor. The demo mode uses 100% synthetic data.

## License

MIT — see [LICENSE](LICENSE).
