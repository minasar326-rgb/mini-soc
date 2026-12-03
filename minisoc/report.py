"""Standalone HTML report export - one self-contained file you can attach to a
ticket or send to a client."""

from __future__ import annotations

import html
import json
from datetime import datetime

from .store import Store

SEV_COLORS = {"critical": "#dc2626", "high": "#ea580c",
              "medium": "#d97706", "low": "#0891b2"}


def build_report(store: Store) -> str:
    s = store.stats()
    alerts = store.recent_alerts(500)
    events = store.recent_events(500)
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    esc = html.escape
    sev_rows = "".join(
        f"<tr><td><span class='badge' style='background:{SEV_COLORS[k]}22;color:{SEV_COLORS[k]}'>{k}</span></td>"
        f"<td>{v}</td></tr>" for k, v in s["by_severity"].items())
    alert_rows = "".join(
        f"<tr><td><span class='badge' style='background:{SEV_COLORS[a['severity']]}22;color:{SEV_COLORS[a['severity']]}'>{esc(a['severity'])}</span></td>"
        f"<td class='mono'>{esc(a['ts'])}</td><td><b>{esc(a['title_en'])}</b><br>{esc(a['title_ar'])}<br>"
        f"<small>{esc(a['description_en'])}</small></td>"
        f"<td class='mono'>{esc(a.get('ip') or '-')}</td><td class='mono'>{esc(a.get('user') or '-')}</td></tr>"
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
  <h2>Alerts / التنبيهات</h2>
  <table><tr><th>Severity</th><th>Time</th><th>Finding</th><th>IP</th><th>User</th></tr>{alert_rows}</table>
</div>
<div class="card">
  <h2>Recent events / أحدث الأحداث</h2>
  <table><tr><th>Time</th><th>Type</th><th>User</th><th>IP</th></tr>{event_rows}</table>
</div>
<p class="small" style="text-align:center">Mini SOC {json.dumps(now)} — monitor only environments you own or are authorized to monitor.</p>
</body></html>"""
