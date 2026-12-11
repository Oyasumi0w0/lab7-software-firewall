"""Консольний клієнт для Admin API брандмауера."""
import argparse
import json
import os
import sys
import urllib.error
import urllib.request

API = os.environ.get("FW_API", "http://127.0.0.1:8081")
TOKEN = os.environ.get("FW_TOKEN", "lab7-secret")


def call(method, path, data=None):
    req = urllib.request.Request(API + path, method=method,
                                 data=json.dumps(data).encode() if data is not None else None,
                                 headers={"Content-Type": "application/json", "X-Admin-Token": TOKEN})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def print_rules(res):
    print(f"Політика за замовчуванням: {res['default_action']}")
    print(f"{'ID':>3} {'ДІЯ':6} {'PROTO':5} {'НАПР':4} {'ДЖЕРЕЛО':22} {'ПРИЗНАЧЕННЯ':22} {'PRIO':>4} {'ON':3} КОМЕНТАР")
    for r in res["rules"]:
        src = f"{r['src_ip_cidr']}:{r['src_port']}"
        dst = f"{r['dst_ip_cidr']}:{r['dst_port']}"
        print(f"{r['id']:>3} {r['action']:6} {r['proto']:5} {r['direction']:4} {src:22} {dst:22} "
              f"{r['priority']:>4} {'так' if r['enabled'] else 'ні':3} {r.get('comment', '')}")


def print_issues(issues):
    if not issues:
        print("Конфліктів не виявлено.")
    for i in issues:
        print(f"[{i['severity'].upper():7}] {i['type']:13} правила {i['rule_ids']} -> діє #{i['winner']}. "
              f"Порада: {i['advice']}")


def main():
    ap = argparse.ArgumentParser(description="Керування брандмауером через API")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="показати правила")
    a = sub.add_parser("add", help="додати правило")
    a.add_argument("action", choices=["allow", "deny"])
    a.add_argument("--proto", default="TCP")
    a.add_argument("--src", default="0.0.0.0/0")
    a.add_argument("--dst", default="0.0.0.0/0")
    a.add_argument("--sport", default="0")
    a.add_argument("--dport", default="0")
    a.add_argument("--dir", default="any")
    a.add_argument("--prio", type=int, default=100)
    a.add_argument("--comment", default="")
    a.add_argument("--disabled", action="store_true")
    a.add_argument("--force", action="store_true")
    for name in ("enable", "disable", "delete", "show"):
        p = sub.add_parser(name)
        p.add_argument("id", type=int)
    s = sub.add_parser("set", help="змінити поля правила: set 3 priority=5")
    s.add_argument("id", type=int)
    s.add_argument("pairs", nargs="+")
    sub.add_parser("conflicts")
    sub.add_parser("reload")
    sub.add_parser("stats")
    lg = sub.add_parser("logs", help="пошук у журналі")
    for f in ("action", "proto", "src", "dst_port", "rule", "event", "since", "q"):
        lg.add_argument("--" + f.replace("_", "-"), dest=f)
    lg.add_argument("--limit", default="20")
    args = ap.parse_args()

    if args.cmd == "list":
        code, res = call("GET", "/rules")
        return print_rules(res)
    if args.cmd == "add":
        body = {"action": args.action, "proto": args.proto, "src_ip_cidr": args.src, "dst_ip_cidr": args.dst,
                "src_port": args.sport, "dst_port": args.dport, "direction": args.dir,
                "priority": args.prio, "enabled": not args.disabled, "comment": args.comment}
        code, res = call("POST", "/rules" + ("?force=1" if args.force else ""), body)
        if code == 201:
            r = res["rule"]
            print(f"[{code}] Додано правило #{r['id']}: {r['action']} {r['proto']}/{r['direction']} "
                  f"{r['src_ip_cidr']}:{r['src_port']} -> {r['dst_ip_cidr']}:{r['dst_port']} prio={r['priority']}")
            print_issues(res["warnings"]) if res["warnings"] else None
        else:
            print(f"[{code}] Правило НЕ додано: {res.get('error')} {res.get('detail', '')}".rstrip())
            if res.get("issues"):
                print(f"(#{max(max(i['rule_ids']) for i in res['issues'])} — номер, який отримало б нове правило)")
            print_issues(res.get("issues", []))
        return
    if args.cmd in ("enable", "disable"):
        code, res = call("POST", f"/rules/{args.id}/{args.cmd}")
        state = "увімкнено" if args.cmd == "enable" else "вимкнено"
        return print(f"[{code}] Правило #{args.id} {state}" if code == 200 else f"[{code}] {res}")
    if args.cmd == "delete":
        code, res = call("DELETE", f"/rules/{args.id}")
        return print(f"[{code}] Правило #{args.id} видалено" if res.get("deleted") else f"[{code}] не знайдено")
    if args.cmd == "set":
        changes = {}
        for kv in args.pairs:
            k, v = kv.split("=", 1)
            changes[k] = int(v) if v.isdigit() else {"true": True, "false": False}.get(v, v)
        code, res = call("PATCH", f"/rules/{args.id}", changes)
        return print(f"[{code}] " + json.dumps(res, ensure_ascii=False, indent=2))
    if args.cmd == "conflicts":
        code, res = call("GET", "/conflicts")
        print(f"Знайдено проблем: {res['count']}")
        return print_issues(res["issues"])
    if args.cmd == "logs":
        qs = "&".join(f"{k}={v}" for k, v in vars(args).items() if k not in ("cmd",) and v)
        code, res = call("GET", "/logs?" + qs)
        for e in reversed(res["events"]):
            print(f"{e['ts'][11:23]} {e['event']:15} {e['action'] or '-':6} {e['proto'] or '-':4} "
                  f"{e['src_ip'] or '-'}:{e['src_port'] or '-'} -> {e['dst_ip'] or '-'}:{e['dst_port'] or '-'} "
                  f"| {e['reason']}")
        return print(f"Знайдено записів: {res['count']}")
    # show, reload, stats — просто друкую відповідь
    path = {"show": f"/rules/{getattr(args, 'id', '')}", "reload": "/reload", "stats": "/stats"}[args.cmd]
    code, res = call("POST" if args.cmd == "reload" else "GET", path)
    print(f"[{code}] " + json.dumps(res, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    sys.exit(main())
