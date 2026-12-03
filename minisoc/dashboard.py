"""Local web dashboard - zero dependencies (http.server + vanilla JS).

Serves a live SOC console on http://127.0.0.1:8000 with:
  - stat cards (events / alerts / open alerts / critical)
  - 24h activity timeline chart
  - severity distribution
  - alert inbox with acknowledge
  - full event feed with type filter
  - top attacker IPs and probed usernames
Arabic RTL by default with an English toggle. Polls the JSON API every 2s.
"""

from __future__ import annotations

import json
import threading
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from .store import Store

PAGE = r"""<!DOCTYPE html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Mini SOC - مركز عمليات الأمن</title>
<style>
:root{
  --bg:#f4f6fb; --card:#ffffff; --ink:#1a2233; --muted:#6b7686; --line:#e6eaf2;
  --accent:#2563eb; --accent-soft:#e8effe;
  --critical:#dc2626; --high:#ea580c; --medium:#d97706; --low:#0891b2;
  --ok:#16a34a;
  --radius:14px; --shadow:0 1px 3px rgba(16,24,40,.06),0 4px 16px rgba(16,24,40,.05);
}
*{box-sizing:border-box;margin:0;padding:0}
body{font-family:'Segoe UI',Tahoma,Arial,sans-serif;background:var(--bg);color:var(--ink);line-height:1.5}
header{background:var(--card);border-bottom:1px solid var(--line);padding:14px 24px;display:flex;align-items:center;gap:14px;position:sticky;top:0;z-index:10}
.logo{width:38px;height:38px;border-radius:10px;background:linear-gradient(135deg,#2563eb,#1e40af);display:flex;align-items:center;justify-content:center;color:#fff;font-weight:700;font-size:17px}
header h1{font-size:18px;font-weight:650}
header .sub{color:var(--muted);font-size:12.5px}
.spacer{flex:1}
.live-dot{display:inline-flex;align-items:center;gap:7px;font-size:12.5px;color:var(--ok);background:#eafaf0;border:1px solid #bde5c9;padding:5px 12px;border-radius:99px}
.live-dot::before{content:'';width:8px;height:8px;border-radius:50%;background:var(--ok);animation:pulse 1.6s infinite}
@keyframes pulse{0%{box-shadow:0 0 0 0 rgba(22,163,74,.4)}70%{box-shadow:0 0 0 7px rgba(22,163,74,0)}100%{box-shadow:0 0 0 0 rgba(22,163,74,0)}}
.lang-btn{border:1px solid var(--line);background:var(--card);color:var(--ink);padding:7px 16px;border-radius:99px;cursor:pointer;font-size:13px;font-weight:600}
.lang-btn:hover{background:var(--accent-soft);border-color:var(--accent);color:var(--accent)}
.wrap{max-width:1280px;margin:0 auto;padding:22px 20px 60px}
.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;margin-bottom:18px}
.card{background:var(--card);border:1px solid var(--line);border-radius:var(--radius);box-shadow:var(--shadow);padding:18px}
.stat .num{font-size:32px;font-weight:750;letter-spacing:-.5px}
.stat .lbl{color:var(--muted);font-size:13px;margin-top:2px}
.stat.crit .num{color:var(--critical)}
.grid{display:grid;grid-template-columns:2fr 1fr;gap:14px;margin-bottom:18px}
@media(max-width:900px){.grid{grid-template-columns:1fr}}
.card h2{font-size:15px;font-weight:700;margin-bottom:14px;display:flex;align-items:center;gap:8px}
.card h2 .tag{font-size:11px;font-weight:600;color:var(--muted);background:var(--bg);border:1px solid var(--line);padding:2px 9px;border-radius:99px}
canvas{width:100%}
.donut-wrap{display:flex;align-items:center;gap:18px}
.donut{width:130px;height:130px;flex-shrink:0}
.legend{flex:1;display:flex;flex-direction:column;gap:8px;font-size:13px}
.legend .row{display:flex;align-items:center;gap:8px}
.legend .dot{width:10px;height:10px;border-radius:3px}
.legend .cnt{margin-inline-start:auto;font-weight:700}
table{width:100%;border-collapse:collapse;font-size:13px}
th{color:var(--muted);font-weight:600;text-align:start;padding:8px 10px;border-bottom:1px solid var(--line);font-size:12px}
td{padding:9px 10px;border-bottom:1px solid var(--line)}
tr:last-child td{border-bottom:none}
.badge{display:inline-block;padding:3px 11px;border-radius:99px;font-size:11.5px;font-weight:700}
.badge.critical{background:#fde8e8;color:var(--critical)}
.badge.high{background:#fdedde;color:var(--high)}
.badge.medium{background:#fdf3dd;color:var(--medium)}
.badge.low{background:#e0f5fa;color:var(--low)}
.badge.type{background:var(--accent-soft);color:var(--accent)}
.ack-btn{border:1px solid var(--line);background:#fff;border-radius:8px;padding:4px 12px;font-size:12px;cursor:pointer;color:var(--muted)}
.ack-btn:hover{color:var(--ok);border-color:var(--ok)}
.acked{opacity:.45}
.mono{font-family:ui-monospace,Consolas,monospace;font-size:12px;direction:ltr;display:inline-block}
.alert-title{font-weight:650;font-size:13.5px}
.alert-desc{color:var(--muted);font-size:12.5px;margin-top:3px}
.filters{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px}
.chip{border:1px solid var(--line);background:#fff;padding:5px 14px;border-radius:99px;font-size:12.5px;cursor:pointer;color:var(--muted)}
.chip.on{background:var(--accent);border-color:var(--accent);color:#fff;font-weight:600}
.scroll{max-height:420px;overflow-y:auto}
.empty{color:var(--muted);text-align:center;padding:30px;font-size:13.5px}
.bar-row{display:flex;align-items:center;gap:10px;margin-bottom:9px;font-size:12.5px}
.bar-row .name{width:130px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.bar-track{flex:1;background:var(--bg);border-radius:6px;height:9px;overflow:hidden}
.bar-fill{height:100%;border-radius:6px;background:linear-gradient(90deg,#2563eb,#60a5fa)}
.bar-row .cnt{width:36px;text-align:end;font-weight:700}
footer{color:var(--muted);text-align:center;font-size:12px;padding:20px}
.mitre{display:inline-block;background:#eef2ff;color:#4338ca;font-size:10.5px;font-weight:700;padding:1px 7px;border-radius:99px;margin-top:4px}
.incident{border:1px solid var(--line);border-inline-start:4px solid var(--accent);border-radius:10px;padding:12px 14px;margin-bottom:12px;background:#fbfcfe}
.incident .head{display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-bottom:6px;font-size:13px}
.incident .verdict{font-weight:700}
.incident .meta{color:var(--muted);font-size:12px;margin-bottom:6px}
.incident ol{margin:4px 0 6px;padding-inline-start:20px;font-size:12.5px;line-height:1.7}
.incident details summary{cursor:pointer;color:var(--accent);font-size:12.5px;font-weight:600;margin-top:4px}
.incident details table{margin-top:8px;font-size:12px}
.tl-alert td{background:#fff5f5}
</style>
</head>
<body>
<header>
  <div class="logo">⛨</div>
  <div>
    <h1 data-i18n="title">مركز عمليات الأمن المصغّر</h1>
    <div class="sub" data-i18n="subtitle">مراقبة محاولات الدخول وكشف الهجمات في الوقت الحقيقي</div>
  </div>
  <div class="spacer"></div>
  <span class="live-dot" data-i18n="live">مباشر</span>
  <button class="lang-btn" id="demoBtn" style="display:none;background:var(--accent);color:#fff;border-color:var(--accent)" data-i18n="demoBtn">تشغيل هجوم تجريبي</button>
  <button class="lang-btn" id="clearBtn" style="display:none" data-i18n="clearBtn">مسح البيانات</button>
  <button class="lang-btn" id="langBtn">English</button>
</header>
<div id="modeBar" style="display:none;background:var(--accent-soft);color:var(--ink);padding:10px 28px;font-size:14px;border-bottom:1px solid var(--line)"></div>

<div class="wrap">
  <div class="cards">
    <div class="card stat"><div class="num" id="stEvents">0</div><div class="lbl" data-i18n="events">حدث أمني</div></div>
    <div class="card stat"><div class="num" id="stAlerts">0</div><div class="lbl" data-i18n="alerts">تنبيه</div></div>
    <div class="card stat"><div class="num" id="stOpen">0</div><div class="lbl" data-i18n="open">تنبيه مفتوح</div></div>
    <div class="card stat crit"><div class="num" id="stCrit">0</div><div class="lbl" data-i18n="critical">حرج</div></div>
  </div>

  <div class="grid">
    <div class="card">
      <h2><span data-i18n="timeline">النشاط خلال ٢٤ ساعة</span><span class="tag" data-i18n="eventsVsAttacks">أحداث / هجمات</span></h2>
      <canvas id="timeline" height="150"></canvas>
    </div>
    <div class="card">
      <h2 data-i18n="severity">شدة التنبيهات</h2>
      <div class="donut-wrap">
        <canvas class="donut" id="donut" width="130" height="130"></canvas>
        <div class="legend" id="legend"></div>
      </div>
    </div>
  </div>

  <div class="grid">
    <div class="card">
      <h2><span data-i18n="alertInbox">صندوق التنبيهات</span></h2>
      <div class="scroll"><table><tbody id="alertsBody"></tbody></table><div class="empty" id="alertsEmpty" data-i18n="noAlerts">لا توجد تنبيهات بعد - النظام يراقب بهدوء.</div></div>
    </div>
    <div class="card">
      <h2 data-i18n="topAttackers">أكثر العناوين مهاجمةً</h2>
      <div id="attackers"></div>
      <h2 style="margin-top:22px" data-i18n="topUsers">أكثر الحسابات استهدافًا</h2>
      <div id="users"></div>
    </div>
  </div>

  <div class="card" id="incidentsCard" style="display:none;margin-bottom:18px">
    <h2 data-i18n="incidents">الحوادث المجمّعة (لكل مهاجم)</h2>
    <div id="incidentsList"></div>
  </div>

  <div class="card">
    <h2 data-i18n="feed">سجل الأحداث</h2>
    <div class="filters" id="filters"></div>
    <div class="scroll"><table><tbody id="eventsBody"></tbody></table><div class="empty" id="eventsEmpty" data-i18n="noEvents">لا توجد أحداث بعد.</div></div>
  </div>
</div>
<footer data-i18n="footer">Mini SOC — راقب بيئتك الخاصة فقط، أو بيئة لديك إذن صريح بمراقبتها.</footer>

<script>
const I18N = {
  ar: {
    title:'مركز عمليات الأمن المصغّر', subtitle:'مراقبة محاولات الدخول وكشف الهجمات في الوقت الحقيقي',
    live:'مباشر', events:'حدث أمني', alerts:'تنبيه', open:'تنبيه مفتوح', critical:'حرج',
    timeline:'النشاط خلال ٢٤ ساعة', eventsVsAttacks:'أحداث / هجمات', severity:'شدة التنبيهات',
    alertInbox:'صندوق التنبيهات', noAlerts:'لا توجد تنبيهات بعد - النظام يراقب بهدوء.',
    topAttackers:'أكثر العناوين مهاجمةً', topUsers:'أكثر الحسابات استهدافًا',
    feed:'سجل الأحداث', noEvents:'لا توجد أحداث بعد.', ack:'تمت المراجعة', acked:'تمت مراجعته',
    footer:'Mini SOC — راقب بيئتك الخاصة فقط، أو بيئة لديك إذن صريح بمراقبتها.',
    sev:{critical:'حرج',high:'عالٍ',medium:'متوسط',low:'منخفض'},
    types:{login_failed:'دخول فاشل',login_success:'دخول ناجح',invalid_user:'مستخدم غير موجود',sudo_command:'أمر sudo',sudo_failed:'sudo فاشل',
      ssh_connection:'اتصال SSH',max_auth_exceeded:'تجاوز محاولات الدخول',scanner_probe:'جس فحص',account_created:'حساب جديد',
      account_modified:'تعديل حساب',account_deleted:'حذف حساب',password_changed:'تغيير كلمة مرور',su_success:'su ناجح',su_failed:'su فاشل',cron_modified:'تعديل cron'},
    all:'الكل', demoBtn:'تشغيل هجوم تجريبي', clearBtn:'مسح البيانات',
    incidents:'الحوادث المجمّعة (لكل مهاجم)', noIncidents:'لا حوادث بعد.', actions:'الإجراءات المقترحة', tlShow:'الخط الزمني للحادث',
    failedL:'دخول فاشل', succL:'دخول ناجح', targetedL:'الحسابات المستهدفة', firstLast:'أول ظهور / آخر ظهور',
    monOn:'جارٍ مراقبة الملف: ', monOff:'مفيش ملف سجلات متاح على الجهاز ده — اضغط «تشغيل هجوم تجريبي» عشان تشوف النظام وهو بيكتشف هجوم (بيانات تجريبية 100%).', demoDone:'تم! اتحمّل هجوم تجريبي.', confirmClear:'مسح كل البيانات؟',
  },
  en: {
    title:'Mini Security Operations Center', subtitle:'Real-time login monitoring and attack detection',
    live:'Live', events:'Security events', alerts:'Alerts', open:'Open alerts', critical:'Critical',
    timeline:'Last 24 hours activity', eventsVsAttacks:'events / attacks', severity:'Alert severity',
    alertInbox:'Alert inbox', noAlerts:'No alerts yet - the system is quietly watching.',
    topAttackers:'Top attacking IPs', topUsers:'Most targeted accounts',
    feed:'Event log', noEvents:'No events yet.', ack:'Acknowledge', acked:'Acknowledged',
    footer:'Mini SOC — monitor only your own environment or one you have explicit permission to monitor.',
    sev:{critical:'Critical',high:'High',medium:'Medium',low:'Low'},
    types:{login_failed:'Failed login',login_success:'Successful login',invalid_user:'Invalid user',sudo_command:'sudo command',sudo_failed:'Failed sudo',
      ssh_connection:'SSH connection',max_auth_exceeded:'Max auth attempts',scanner_probe:'Scanner probe',account_created:'Account created',
      account_modified:'Account modified',account_deleted:'Account deleted',password_changed:'Password changed',su_success:'su success',su_failed:'su failed',cron_modified:'Cron modified'},
    all:'All', demoBtn:'Run demo attack', clearBtn:'Clear data',
    incidents:'Correlated incidents (per attacker)', noIncidents:'No incidents yet.', actions:'Recommended actions', tlShow:'Incident timeline',
    failedL:'failed', succL:'successful', targetedL:'Targeted accounts', firstLast:'First seen / last seen',
    monOn:'Monitoring log file: ', monOff:'No readable auth log on this machine - press "Run demo attack" to watch the system detect an attack (100% synthetic data).', demoDone:'Done! Demo attack loaded.', confirmClear:'Clear all data?',
  }
};
let lang = new URLSearchParams(location.search).get('lang') || localStorage.getItem('minisoc-lang') || 'ar';
let curFilter = 'all';
const T = () => I18N[lang];

function applyLang(){
  document.documentElement.lang = lang;
  document.documentElement.dir = lang === 'ar' ? 'rtl' : 'ltr';
  document.getElementById('langBtn').textContent = lang === 'ar' ? 'English' : 'العربية';
  document.querySelectorAll('[data-i18n]').forEach(el=>{
    const k = el.getAttribute('data-i18n');
    if (T()[k]) el.textContent = T()[k];
  });
}
document.getElementById('langBtn').onclick = ()=>{
  lang = lang === 'ar' ? 'en' : 'ar';
  localStorage.setItem('minisoc-lang', lang);
  applyLang(); refresh(); showMode();
};

let modeInfo = null;
function showMode(){
  if(!modeInfo || !modeInfo.app) return;
  document.getElementById('demoBtn').style.display = '';
  document.getElementById('clearBtn').style.display = '';
  const bar = document.getElementById('modeBar');
  bar.style.display = '';
  bar.textContent = modeInfo.monitoring ? T().monOn + modeInfo.monitoring : T().monOff;
}
fetch('/api/mode').then(r=>r.json()).then(m=>{modeInfo=m; showMode();}).catch(()=>{});
document.getElementById('demoBtn').onclick = async ()=>{
  const b = document.getElementById('demoBtn'); b.disabled = true;
  try { await fetch('/api/demo',{method:'POST'}); await refresh(); alert(T().demoDone); } finally { b.disabled = false; }
};
document.getElementById('clearBtn').onclick = async ()=>{
  if(!confirm(T().confirmClear)) return;
  await fetch('/api/clear',{method:'POST'}); await refresh();
};

const esc = s => (s==null?'':String(s)).replace(/[&<>"']/g, c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));

async function api(path){
  const r = await fetch('/api/'+path);
  return r.json();
}

function drawTimeline(data){
  const cv = document.getElementById('timeline');
  const W = cv.width = cv.offsetWidth * devicePixelRatio;
  const H = cv.height = 150 * devicePixelRatio;
  const ctx = cv.getContext('2d');
  ctx.scale(devicePixelRatio, devicePixelRatio);
  const w = cv.offsetWidth, h = 150, pad = 4;
  const max = Math.max(1, ...data.map(d=>d.events));
  const bw = (w - pad*2) / data.length;
  data.forEach((d,i)=>{
    const x = pad + i*bw;
    const eh = (d.events/max)*(h-26);
    ctx.fillStyle = '#dbe6fd';
    ctx.fillRect(x+1, h-18-eh, bw-3, eh);
    const ah = (d.attacks/max)*(h-26);
    ctx.fillStyle = '#f87171';
    ctx.fillRect(x+1, h-18-ah, bw-3, ah);
  });
  ctx.fillStyle = '#9aa6ba'; ctx.font = '10px sans-serif';
  [0,8,16,23].forEach(i=>{ if(data[i]) ctx.fillText(data[i].label, pad+i*bw, h-4); });
}

function drawDonut(bySev){
  const cv = document.getElementById('donut');
  const ctx = cv.getContext('2d');
  const colors = {critical:'#dc2626',high:'#ea580c',medium:'#d97706',low:'#0891b2'};
  const total = Math.max(0, ...Object.values(bySev)) === 0 ? 0 : Object.values(bySev).reduce((a,b)=>a+b,0);
  ctx.clearRect(0,0,130,130);
  let start = -Math.PI/2;
  if (total === 0){
    ctx.beginPath(); ctx.arc(65,65,52,0,2*Math.PI);
    ctx.lineWidth = 22; ctx.strokeStyle = '#eef1f7'; ctx.stroke();
  } else {
    for (const [sev,cnt] of Object.entries(bySev)){
      if (!cnt) continue;
      const ang = cnt/total * 2*Math.PI;
      ctx.beginPath(); ctx.arc(65,65,52,start,start+ang);
      ctx.lineWidth = 22; ctx.strokeStyle = colors[sev]; ctx.stroke();
      start += ang;
    }
  }
  ctx.fillStyle = '#1a2233'; ctx.font = '700 22px sans-serif';
  ctx.textAlign = 'center'; ctx.textBaseline = 'middle';
  ctx.fillText(total, 65, 65);
  const legend = document.getElementById('legend');
  legend.innerHTML = Object.entries(bySev).map(([sev,cnt])=>
    `<div class="row"><span class="dot" style="background:${colors[sev]}"></span>${T().sev[sev]}<span class="cnt">${cnt}</span></div>`
  ).join('');
}

function barList(elId, rows, nameKey){
  const el = document.getElementById(elId);
  if (!rows.length){ el.innerHTML = '<div class="empty">—</div>'; return; }
  const max = rows[0].count;
  el.innerHTML = rows.map(r=>`
    <div class="bar-row">
      <span class="name mono">${esc(r[nameKey])}</span>
      <span class="bar-track"><span class="bar-fill" style="display:block;width:${(r.count/max*100).toFixed(1)}%"></span></span>
      <span class="cnt">${r.count}</span>
    </div>`).join('');
}

function mitreChip(a){
  try{
    const ev = typeof a.evidence === 'string' ? JSON.parse(a.evidence||'{}') : (a.evidence||{});
    if (ev.mitre) return `<span class="mitre" title="MITRE ATT&CK">⚑ ${esc(ev.mitre)}</span>`;
  }catch(e){}
  return '';
}

function renderAlerts(alerts){
  const body = document.getElementById('alertsBody');
  document.getElementById('alertsEmpty').style.display = alerts.length ? 'none' : 'block';
  body.innerHTML = alerts.map(a=>`
    <tr class="${a.acknowledged?'acked':''}">
      <td style="white-space:nowrap"><span class="badge ${a.severity}">${T().sev[a.severity]||a.severity}</span></td>
      <td>
        <div class="alert-title">${esc(lang==='ar'?a.title_ar:a.title_en)}</div>
        <div class="alert-desc">${esc(lang==='ar'?a.description_ar:a.description_en)}</div>
        <div class="alert-desc mono">${esc(a.ts)}${a.ip?' · '+esc(a.ip):''}${a.user?' · '+esc(a.user):''}</div>
        ${mitreChip(a)}
      </td>
      <td>${a.acknowledged ? `<span class="alert-desc">${T().acked}</span>` : `<button class="ack-btn" onclick="ack(${a.id})">${T().ack}</button>`}</td>
    </tr>`).join('');
}

function renderIncidents(list){
  const card = document.getElementById('incidentsCard');
  const el = document.getElementById('incidentsList');
  if(!list || !list.length){ card.style.display='none'; return; }
  card.style.display='';
  const sevColor = {critical:'var(--critical)',high:'var(--high)',medium:'var(--medium)',low:'var(--low)'};
  el.innerHTML = list.map(inc=>{
    const tech = (inc.techniques||[]).map(t=>`<span class="mitre">⚑ ${esc(t)}</span>`).join(' ');
    const acts = (inc.actions||[]).map(a=>`<li>${esc(lang==='ar'?a.ar:a.en)}</li>`).join('');
    const tl = (inc.timeline||[]).map(t=>`<tr class="${t.kind==='alert'?'tl-alert':''}">
      <td class="mono">${esc(t.ts)}</td>
      <td>${t.kind==='alert'?'⚠ <b>'+esc(t.type)+'</b>':esc(t.type)}</td>
      <td class="mono">${esc(t.user||'—')}</td>
      <td class="mono" style="color:var(--muted);max-width:300px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc((t.text||'').slice(0,120))}</td></tr>`).join('');
    return `<div class="incident" style="border-inline-start-color:${sevColor[inc.severity]||'var(--accent)'}">
      <div class="head"><span class="badge ${inc.severity}">${T().sev[inc.severity]||inc.severity}</span>
        <b class="mono">${esc(inc.ip)}</b>
        <span class="verdict">${esc(lang==='ar'?inc.verdict_ar:inc.verdict_en)}</span>${tech}</div>
      <div class="meta">${inc.alert_count} ${T().alerts} · ${inc.failed_logins} ${T().failedL} · ${inc.successful_logins} ${T().succL}
        · ${T().targetedL}: <b class="mono">${esc((inc.targeted_users||[]).slice(0,10).join(', ')||'—')}</b><br>
        ${T().firstLast}: ${esc(inc.first_seen)} / ${esc(inc.last_seen)}</div>
      ${acts?'<b style="font-size:12.5px">'+T().actions+':</b><ol>'+acts+'</ol>':''}
      <details><summary>${T().tlShow} (${(inc.timeline||[]).length})</summary>
        <table><tbody>${tl}</tbody></table></details>
    </div>`;
  }).join('');
}

async function ack(id){
  await fetch('/api/ack?id='+id, {method:'POST'});
  refresh();
}

function renderEvents(events){
  const body = document.getElementById('eventsBody');
  const rows = curFilter==='all' ? events : events.filter(e=>e.event_type===curFilter);
  document.getElementById('eventsEmpty').style.display = rows.length ? 'none' : 'block';
  body.innerHTML = rows.map(e=>`
    <tr>
      <td><span class="badge type">${T().types[e.event_type]||e.event_type}</span></td>
      <td class="mono">${esc(e.ts)}</td>
      <td class="mono">${esc(e.user||'—')}</td>
      <td class="mono">${esc(e.ip||'—')}</td>
      <td class="mono" style="color:var(--muted);max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap">${esc(e.raw)}</td>
    </tr>`).join('');
}

function renderFilters(events){
  const types = ['all', ...new Set(events.map(e=>e.event_type))];
  const el = document.getElementById('filters');
  el.innerHTML = types.map(t=>
    `<button class="chip ${t===curFilter?'on':''}" onclick="curFilter='${t}';refresh()">${t==='all'?T().all:(T().types[t]||t)}</button>`
  ).join('');
}

async function refresh(){
  const [stats, alerts, events, timeline, incidents] = await Promise.all([
    api('stats'), api('alerts'), api('events'), api('timeline'), api('incidents')
  ]);
  document.getElementById('stEvents').textContent = stats.total_events;
  document.getElementById('stAlerts').textContent = stats.total_alerts;
  document.getElementById('stOpen').textContent = stats.open_alerts;
  document.getElementById('stCrit').textContent = stats.by_severity.critical || 0;
  drawTimeline(timeline);
  drawDonut(stats.by_severity);
  barList('attackers', stats.top_attackers, 'ip');
  barList('users', stats.top_users, 'user');
  renderAlerts(alerts);
  renderIncidents(incidents);
  renderFilters(events);
  renderEvents(events);
}

applyLang();
refresh();
setInterval(refresh, 2000);
</script>
</body>
</html>
"""


def make_handler(store: Store, actions=None, mode=None):
    class Handler(BaseHTTPRequestHandler):
        def _send_json(self, obj, status=200):
            body = json.dumps(obj, ensure_ascii=False).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def _send_html(self, html):
            body = html.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):   # keep the console clean
            pass

        def do_GET(self):
            path = urlparse(self.path).path
            if path in ("/", "/index.html"):
                return self._send_html(PAGE)
            if path == "/api/stats":
                return self._send_json(store.stats())
            if path == "/api/alerts":
                return self._send_json(store.recent_alerts(200))
            if path == "/api/events":
                q = parse_qs(urlparse(self.path).query)
                limit = int(q.get("limit", [300])[0])
                return self._send_json(store.recent_events(min(limit, 1000)))
            if path == "/api/timeline":
                return self._send_json(store.timeline())
            if path == "/api/incidents":
                from .incidents import build_incidents
                return self._send_json(build_incidents(store))
            if path == "/api/mode":
                return self._send_json(mode or {"app": False})
            self.send_error(404)

        def do_POST(self):
            path = urlparse(self.path).path
            if path == "/api/ack":
                q = parse_qs(urlparse(self.path).query)
                try:
                    store.acknowledge_alert(int(q["id"][0]))
                except (KeyError, ValueError):
                    return self._send_json({"ok": False}, 400)
                return self._send_json({"ok": True})
            if path in ("/api/demo", "/api/clear") and actions:
                fn = actions.get(path.rsplit("/", 1)[1])
                if fn:
                    n = fn()
                    return self._send_json({"ok": True, "n": n})
            self.send_error(404)

    return Handler


def serve(store: Store, host: str = "127.0.0.1", port: int = 8000,
          open_browser: bool = True, actions=None, mode=None):
    server = ThreadingHTTPServer((host, port), make_handler(store, actions, mode))
    url = f"http://{host}:{server.server_address[1]}"
    print(f"Dashboard: {url}")
    if open_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
