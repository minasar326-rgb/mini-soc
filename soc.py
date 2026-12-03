#!/usr/bin/env python3
"""Mini SOC - a lightweight Security Operations Center.

Usage:
    python3 soc.py demo [--live] [--dashboard]   Replay a realistic attack scenario
    python3 soc.py monitor [--log PATH]          Watch auth logs in real time
    python3 soc.py start [--log PATH]            Monitor + dashboard together
    python3 soc.py app                           Double-click app mode (default with no arguments)
    python3 soc.py dashboard [--port 8000]       Open the web console only
    python3 soc.py stats                         Console summary of the DB
    python3 soc.py export [--out report.html]    Export a standalone HTML report
    python3 soc.py clear                         Wipe the local database

Ethics: monitor only systems you own or have explicit written permission to
monitor. The demo scenario uses entirely synthetic data.
"""

from __future__ import annotations

import argparse
import json
import signal
import sys
import threading
from pathlib import Path

for _s in (sys.stdout, sys.stderr):  # Windows consoles: never crash on Arabic/emoji
    try:
        _s.reconfigure(encoding="utf-8", errors="replace", line_buffering=True)
    except Exception:
        pass

from minisoc import __version__
from minisoc.alerter import Alerter
from minisoc.dashboard import serve
from minisoc.demo import run_demo
from minisoc.engine import Engine, default_db_path, find_auth_log
from minisoc.store import Store

BANNER = r"""
  __  __ _       _   ____   ___   ____
 |  \/  (_)_ __ (_) / ___| / _ \ / ___|
 | |\/| | | '_ \| | \___ \| | | | |
 | |  | | | | | | |  ___) | |_| | |___
 |_|  |_|_|_| |_|_| |____/ \___/ \____|
"""


def load_config() -> dict:
    for p in (Path.cwd() / "config.json",
              Path(__file__).resolve().parent / "config.json"):
        if p.exists():
            try:
                return json.loads(p.read_text())
            except json.JSONDecodeError as exc:
                print(f"[!] config.json is invalid: {exc}")
    return {}


def make_engine(db: str, config: dict, quiet: bool) -> tuple[Store, Engine]:
    store = Store(db)
    return store, Engine(store, Alerter(config, quiet=quiet))


def cmd_demo(args):
    store, engine = make_engine(args.db, load_config(), quiet=False)
    print(BANNER)
    print(f"[*] Replaying demo attack scenario into {args.db} ...")
    n = run_demo(engine, live=args.live)
    print(f"[+] {n} log lines processed, {engine.alerts_raised} alerts raised.")
    if args.dashboard:
        serve(store, port=args.port)
    else:
        print(f"[*] Open the console with:  python3 soc.py dashboard")
    store.close()


def cmd_monitor(args):
    log = args.log or find_auth_log()
    if not log:
        print("[!] No readable auth log found. Pass one with --log PATH")
        print("    (Kali/Debian: /var/log/auth.log - may need sudo)")
        sys.exit(2)
    store, engine = make_engine(args.db, load_config(), quiet=False)
    print(BANNER)
    print(f"[*] Monitoring {log}  (Ctrl+C to stop)")
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    if args.import_history:
        print("[*] Importing existing log history...")
        n = engine.scan_file(log)
        print(f"[+] Imported {n} security events from history.")
    engine.tail(log, stop_flag=stop.is_set, from_end=not args.import_history)
    store.close()


def cmd_start(args):
    log = args.log or find_auth_log()
    store, engine = make_engine(args.db, load_config(), quiet=False)
    print(BANNER)
    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *_: stop.set())
    if log:
        if args.import_history:
            engine.scan_file(log)
        t = threading.Thread(
            target=engine.tail,
            kwargs=dict(path=log, stop_flag=stop.is_set,
                        from_end=not args.import_history),
            daemon=True)
        t.start()
        print(f"[*] Monitoring {log}")
    else:
        print("[!] No readable auth log found - dashboard only.")
        print("    Pass --log PATH or run with sudo to read /var/log/auth.log")
    serve(store, port=args.port)
    stop.set()
    store.close()


def cmd_app(args):
    """Double-click mode: monitor (if a log exists) + dashboard + demo button."""
    log = find_auth_log()
    store, engine = make_engine(args.db, load_config(), quiet=True)
    print(BANNER)
    print("Mini SOC app - monitor only systems you own or are authorised to monitor.")
    stop = threading.Event()
    if log:
        threading.Thread(target=engine.tail, kwargs=dict(
            path=log, stop_flag=stop.is_set, from_end=True), daemon=True).start()
        print(f"[*] Monitoring {log}")
    else:
        print("[!] No readable auth log - use the demo button in the page.")

    def do_demo():
        return run_demo(engine, live=False)

    def do_clear():
        store.clear_all()
        return 0

    print("(close this window to stop it)")
    serve(store, port=args.port, actions={"demo": do_demo, "clear": do_clear},
          mode={"app": True, "monitoring": log})
    stop.set()
    store.close()


def cmd_dashboard(args):
    store = Store(args.db)
    print(BANNER)
    serve(store, port=args.port)
    store.close()


def cmd_stats(args):
    store = Store(args.db)
    s = store.stats()
    print(BANNER)
    print(f"  Events:        {s['total_events']}")
    print(f"  Alerts:        {s['total_alerts']}  (open: {s['open_alerts']})")
    for sev, cnt in s["by_severity"].items():
        print(f"    {sev:9s} {cnt}")
    if s["top_attackers"]:
        print("  Top attacking IPs:")
        for row in s["top_attackers"]:
            print(f"    {row['ip']:18s} {row['count']}")
    store.close()


def cmd_export(args):
    from minisoc.report import build_report
    store = Store(args.db)
    out = build_report(store)
    Path(args.out).write_text(out, encoding="utf-8")
    print(f"[+] Report written to {args.out}")
    store.close()


def cmd_clear(args):
    store = Store(args.db)
    store.clear_all()
    print("[+] Database cleared.")
    store.close()


def main():
    p = argparse.ArgumentParser(
        prog="soc.py", description="Mini SOC - lightweight Security Operations Center")
    p.add_argument("--version", action="version", version=f"minisoc {__version__}")
    p.add_argument("--db", default=default_db_path(),
                   help="SQLite database path (default: ~/.local/share/minisoc/minisoc.db)")
    sub = p.add_subparsers(dest="cmd")

    ap = sub.add_parser("app", help="double-click app mode (monitor + dashboard + demo button)")
    ap.add_argument("--port", type=int, default=0, help="0 = pick a free port")
    ap.set_defaults(fn=cmd_app)

    d = sub.add_parser("demo", help="replay a synthetic attack scenario")
    d.add_argument("--live", action="store_true", help="replay in real time (~60s)")
    d.add_argument("--dashboard", action="store_true", help="open dashboard after seeding")
    d.add_argument("--port", type=int, default=8000)
    d.set_defaults(fn=cmd_demo)

    m = sub.add_parser("monitor", help="watch auth logs in real time")
    m.add_argument("--log", help="auth log path (default: auto-detect)")
    m.add_argument("--import-history", action="store_true",
                   help="parse the whole existing log before following")
    m.set_defaults(fn=cmd_monitor)

    s = sub.add_parser("start", help="monitor + dashboard together")
    s.add_argument("--log", help="auth log path (default: auto-detect)")
    s.add_argument("--import-history", action="store_true")
    s.add_argument("--port", type=int, default=8000)
    s.set_defaults(fn=cmd_start)

    db = sub.add_parser("dashboard", help="open the web console only")
    db.add_argument("--port", type=int, default=8000)
    db.set_defaults(fn=cmd_dashboard)

    st = sub.add_parser("stats", help="console summary")
    st.set_defaults(fn=cmd_stats)

    ex = sub.add_parser("export", help="export a standalone HTML report")
    ex.add_argument("--out", default="minisoc-report.html")
    ex.set_defaults(fn=cmd_export)

    cl = sub.add_parser("clear", help="wipe the local database")
    cl.set_defaults(fn=cmd_clear)

    argv = sys.argv[1:]
    if not argv:
        argv = ["app"]
    args = p.parse_args(argv)
    args.fn(args)


if __name__ == "__main__":
    main()
