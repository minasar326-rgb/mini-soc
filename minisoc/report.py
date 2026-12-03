"""Standalone HTML report export - one self-contained file you can attach to a
ticket or send to a client."""

from __future__ import annotations

import html
import json
from datetime import datetime

from .incidents import account_incidents, build_incidents
from .store import Store

SEV_COLORS = {"critical": "#dc2626", "high": "#ea580c",
              "medium": "#d97706", "low": "#0891b2"}


def _mitre_chips(alert_evidence) -> str:
    try:
        ev = json.loads(alert_evidence or "{}") if isinstance(alert_evidence, str) else (alert_evidence or {})
    except ValueError:
        ev = {}
    m = (ev or {}).get("mitre")
    if not m:
        return ""
    return (f"<span class='mitre' title='MITRE ATT&CK technique'>&#9873; {html.escape(m)}</span>")


def build_report(store: Store) -> str:
    s = store.stats()
    alerts = store.recent_alerts(500)
    events = store.recent_events(500)
    incidents = build_incidents(store)
    local_incidents = account_incidents(store)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    esc = html.escape

    # ---- incident cards ----
    inc_cards = ""
    for inc in incidents:
        sev_c = SEV_COLORS[inc["severity"]]
        tech = " ".join(f"<span class='mitre'>&#9873; {esc(t)}</span>" for t in inc["techniques"])
        actions = "".join(
            f"<li>{esc(a['en'])}<br><small>{esc(a['ar'])}</small></li>" for a in inc["actions"])
        tl = "".join(
            f"<tr class='{ 'tl-alert' if t['kind']=='alert' else '' }'>"
            f"<td class='mono'>{esc(t['ts'])}</td>"
            f"<td>{'&#9888; <b>' + esc(t['type']) + '</b>' if t['kind']=='alert' else esc(t['type'])}</td>"
            f"<td class='mono'>{esc(t.get('user') or '-')}</td>"
            f"<td class='small'>{esc(t.get('text','')[:160])}</td></tr>"
            for t in inc["timeline"])
        inc_cards += f"""
<div class="incident" style="border-inline-start:4px solid {sev_c}">
  <div class="inc-head">
    <span class="badge" style="background:{sev_c}22;color:{sev_c}">{inc['severity'].upper()}</span>
    <b class="mono">{esc(inc['ip'])}</b>
    <span class="verdict">{esc(inc['verdict_en'])} - {esc(inc['verdict_ar'])}</span>
    {tech}
  </div>
  <div class="small">
    {inc['alert_count']} alerts &middot; {inc['failed_logins']} failed logins &middot;
    {inc['successful_logins']} successful &middot; targeted: <b class="mono">{esc(', '.join(inc['targeted_users'][:12]) or '-')}</b><br>
    First seen {esc(inc['first_seen'])} &middot; last seen {esc(inc['last_seen'])}
  </div>
  {'<h3>Recommended actions / الإجراءات المقترحة</h3><ol>' + actions + '</ol>' if actions else ''}
  <details><summary>Incident timeline ({len(inc['timeline'])}) / الخط الزمني</summary>
    <table><tr><th>Time</th><th>Type</th><th>User</th><th>Detail</th></tr>{tl}</table>
  </details>
</div>"""

    local_rows = "".join(
        f"<tr><td><span class='badge' style='background:{SEV_COLORS[a['severity']]}22;color:{SEV_COLORS[a['severity']]}'>{esc(a['severity'])}</span></td>"
        f"<td class='mono'>{esc(a['ts'])}</td><td><b>{esc(a['title_en'])}</b><br>{esc(a['title_ar'])}<br>"
        f"<small>{esc(a['description_en'])}</small></td>"
        f"<td class='mono'>{esc(a.get('user') or '-')}</td>"
        f"<td>{('<span class=mitre>&#9873; ' + esc(a['mitre']) + '</span>') if a.get('mitre') else ''}</td></tr>"
        for a in local_incidents)
    sev_rows = "".join(
        f"<tr><td><span class='badge' style='background:{SEV_COLORS[k]}22;color:{SEV_COLORS[k]}'>{k}</span></td>"
        f"<td>{v}</td></tr>" for k, v in s["by_severity"].items())
    alert_rows = "".join(
        f"<tr><td><span class='badge' style='background:{SEV_COLORS[a['severity']]}22;color:{SEV_COLORS[a['severity']]}'>{esc(a['severity'])}</span></td>"
        f"<td class='mono'>{esc(a['ts'])}</td><td><b>{esc(a['title_en'])}</b><br>{esc(a['title_ar'])}<br>"
        f"<small>{esc(a['description_en'])}</small></td>"
        f"<td class='mono'>{esc(a.get('ip') or '-')}</td><td class='mono'>{esc(a.get('user') or '-')}</td>"
        f"<td>{_mitre_chips(a.get('evidence'))}</td></tr>"
        for a in alerts)
    event_rows = "".join(
        f"<tr><td class='mono'>{esc(e['ts'])}</td><td>{esc(e['event_type'])}</td>"
        f"<td class='mono'>{esc(e.get('user') or '-')}</td><td class='mono'>{esc(e.get('ip') or '-')}</td></tr>"
        for e in events)

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<title>Mini SOC Security Report - {now}</title>
<style>
body{{font-family:'Segoe UI',Tahoma,Arial,sans-serif;background:#f4f6fb;color:#1a2233;margin:0;padding:32px}}
.card{{background:#fff;border:1px solid #e6eaf2;border-radius:14px;padding:22px;max-width:1100px;margin:0 auto 18px;box-shadow:0 1px 3px rgba(16,24,40,.06)}}
h1{{font-size:22px}} h2{{font-size:16px;margin-bottom:12px}}
table{{width:100%;border-collapse:collapse;font-size:13px}}
th{{text-align:left;color:#6b7686;border-bottom:1px solid #e6eaf2;padding:8px;font-size:12px}}
td{{border-bottom:1px solid #eef1f7;padding:8px;vertical-align:top}}
.badge{{padding:3px 10px;border-radius:99px;font-size:11.5px;font-weight:700}}
.mono{{font-family:Consolas,monospace;font-size:12px}}
.stats{{display:flex;gap:16px;flex-wrap:wrap}}
.stat{{flex:1;min-width:140px;background:#f8fafd;border:1px solid #e6eaf2;border-radius:10px;padding:14px}}
.stat b{{font-size:26px;display:block}}
.small{{color:#6b7686;font-size:12.5px}}
.mitre{{display:inline-block;background:#eef2ff;color:#4338ca;font-size:11px;font-weight:700;
       padding:2px 8px;border-radius:99px;margin:2px}}
.incident{{background:#fbfcfe;border:1px solid #e6eaf2;border-radius:10px;padding:14px 16px;margin-bottom:14px}}
.inc-head{{display:flex;gap:10px;align-items:center;flex-wrap:wrap;margin-bottom:6px}}
.inc-head .verdict{{font-weight:700}}
.incident h3{{font-size:13px;margin:10px 0 4px}}
.incident ol{{margin:4px 0 8px;padding-inline-start:22px;font-size:13px;line-height:1.7}}
.incident details summary{{cursor:pointer;color:#4338ca;font-size:13px;font-weight:600}}
.tr-alert td{{background:#fff5f5}}
.tl-alert td{{background:#fff5f5}}
</style></head><body>
<div class="card">
  <h1>⛨ Mini SOC - Security Report</h1>
  <p class="small">Generated {now} · تقرير أمني من مركز عمليات الأمن المصغّر</p>
</div>
<div class="card">
  <h2>Summary / الملخص</h2>
  <div class="stats">
    <div class="stat"><b>{s['total_events']}</b>Security events<br><span class="small">حدث أمني</span></div>
    <div class="stat"><b>{s['total_alerts']}</b>Alerts<br><span class="small">تنبيه</span></div>
    <div class="stat"><b>{s['open_alerts']}</b>Open alerts<br><span class="small">تنبيه مفتوح</span></div>
    <div class="stat"><b>{s['by_severity'].get('critical', 0)}</b>Critical<br><span class="small">حرج</span></div>
  </div>
  <h2 style="margin-top:18px">Alerts by severity / التنبيهات حسب الشدة</h2>
  <table><tr><th>Severity</th><th>Count</th></tr>{sev_rows}</table>
</div>
<div class="card">
  <h2>Incidents (correlated per attacker IP) / الحوادث المجمّعة لكل مهاجم</h2>
  {inc_cards if inc_cards else '<p class="small">No incidents correlated yet. / لا حوادث بعد.</p>'}
</div>
<div class="card">
  <h2>Account &amp; privilege events / أحداث الحسابات والصلاحيات</h2>
  <table><tr><th>Severity</th><th>Time</th><th>Finding</th><th>User</th><th>ATT&amp;CK</th></tr>
  {local_rows if local_rows else '<tr><td colspan=5 class=small>None. / لا يوجد.</td></tr>'}</table>
</div>
<div class="card">
  <h2>Alerts / التنبيهات</h2>
  <table><tr><th>Severity</th><th>Time</th><th>Finding</th><th>IP</th><th>User</th><th>ATT&amp;CK</th></tr>{alert_rows}</table>
</div>
<div class="card">
  <h2>Recent events / أحدث الأحداث</h2>
  <table><tr><th>Time</th><th>Type</th><th>User</th><th>IP</th></tr>{event_rows}</table>
</div>
<p class="small" style="text-align:center">Mini SOC {json.dumps(now)} — monitor only environments you own or are authorized to monitor.</p>
</body></html>"""
