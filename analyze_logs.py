"""Офлайн-аналіз журналу брандмауера: пошук, статистика, аномалії, дублікати правил."""
import argparse
import collections
import csv
import json
import sys
from datetime import datetime


def load(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def ts(e):
    return datetime.fromisoformat(e["ts"]).timestamp()


def filt(events, a):
    """Я відбираю події за всіма заданими критеріями одночасно."""
    out = []
    for e in events:
        if a.action and e.get("action") != a.action: continue
        if a.proto and e.get("proto") != a.proto.upper(): continue
        if a.src and e.get("src_ip") != a.src: continue
        if a.dst_port and e.get("dst_port") != a.dst_port: continue
        if a.rule and e.get("rule_id") != a.rule: continue
        if a.event and not e.get("event", "").startswith(a.event): continue
        if a.since and e["ts"] < a.since: continue
        if a.until and e["ts"] > a.until: continue
        if a.grep and a.grep.lower() not in json.dumps(e, ensure_ascii=False).lower(): continue
        out.append(e)
    return out


def stats(events):
    traffic = [e for e in events if e.get("action") in ("allow", "deny")]
    by_event = collections.Counter(e["event"] for e in events)
    by_action = collections.Counter(e["action"] for e in traffic)
    by_proto = collections.Counter(f"{e['proto']}/{e['action']}" for e in traffic)
    denied_src = collections.Counter(e["src_ip"] for e in traffic if e["action"] == "deny")
    denied_port = collections.Counter(e["dst_port"] for e in traffic if e["action"] == "deny")
    rules = collections.Counter(e["rule_id"] for e in traffic if e.get("rule_id"))
    print("=== СТАТИСТИКА ===")
    print(f"Усього подій: {len(events)}  (трафік: {len(traffic)})")
    print("За типом події:", dict(by_event))
    print("За дією:", dict(by_action))
    print("Протокол/дія:", dict(by_proto))
    print("Топ заблокованих джерел:", denied_src.most_common(5))
    print("Топ заблокованих портів призначення:", denied_port.most_common(5))
    print("Найчастіше спрацьовані правила:", rules.most_common(5))


def anomalies(events, scan_ports=4, burst=5, window=10.0):
    """Я шукаю сканування портів, сплески блокувань і повтори однакових пакетів."""
    traffic = sorted((e for e in events if e.get("action") in ("allow", "deny")), key=ts)
    found = []
    by_src = collections.defaultdict(list)
    for e in traffic:
        by_src[e["src_ip"]].append(e)
    for src, evs in by_src.items():
        # 1) сканування: звернення до багатьох різних сервісів (портів) за коротке вікно
        for i, e in enumerate(evs):
            svc = {x.get("service") for x in evs[i:] if ts(x) - ts(e) <= window}
            if len(svc) >= scan_ports:
                found.append(("port_scan", src, f"{len(svc)} різних сервісів за {window:.0f} с: {sorted(svc)}"))
                break
        # 2) сплеск блокувань
        denies = [x for x in evs if x["action"] == "deny"]
        for i, e in enumerate(denies):
            n = sum(1 for x in denies[i:] if ts(x) - ts(e) <= window)
            if n >= burst:
                found.append(("deny_burst", src, f"{n} блокувань за {window:.0f} с"))
                break
    # 3) дублікати подій: однакові src/dst/proto/дія підряд у межах 1 с
    seen = collections.Counter()
    for e in traffic:
        key = (e["src_ip"], e["dst_ip"], e["dst_port"], e["proto"], e["action"], int(ts(e)))
        seen[key] += 1
    for key, n in seen.items():
        if n >= 3:
            found.append(("repeat", key[0], f"{n} однакових подій {key[3]} -> {key[1]}:{key[2]} ({key[4]}) за 1 с"))
    print("=== АНОМАЛІЇ ===")
    if not found:
        print("Аномалій не виявлено.")
    for kind, src, msg in found:
        print(f"[{kind:10}] {src:15} {msg}")
    return found


def rule_check(path):
    """Я перевіряю файл правил на конфлікти без запуску брандмауера."""
    sys.path.insert(0, ".")
    from firewall.rules import Rule
    from firewall.conflicts import analyze
    data = json.load(open(path, encoding="utf-8"))
    rules = [Rule.from_dict(r) for r in data["rules"]]
    issues = analyze(rules, include_disabled=True)
    print(f"=== КОНФЛІКТИ ПРАВИЛ ({path}) ===")
    for i in issues:
        print(f"[{i['severity']:7}] {i['type']:13} {i['rule_ids']} -> діє #{i['winner']}; {i['advice']}")
    if not issues:
        print("Конфліктів не виявлено.")


def main():
    ap = argparse.ArgumentParser(description="Аналізатор журналу брандмауера")
    ap.add_argument("log", nargs="?", default="logs/events.jsonl")
    ap.add_argument("--action"); ap.add_argument("--proto"); ap.add_argument("--src")
    ap.add_argument("--dst-port", type=int); ap.add_argument("--rule", type=int)
    ap.add_argument("--event"); ap.add_argument("--since"); ap.add_argument("--until")
    ap.add_argument("--grep", help="пошук підрядка в будь-якому полі")
    ap.add_argument("--show", action="store_true", help="вивести знайдені події")
    ap.add_argument("--stats", action="store_true")
    ap.add_argument("--anomalies", action="store_true")
    ap.add_argument("--rules", help="перевірити файл правил на конфлікти")
    ap.add_argument("--csv", help="експорт відібраних подій у CSV")
    a = ap.parse_args()

    if a.rules:
        rule_check(a.rules)
        if not (a.stats or a.anomalies or a.show):
            return
    events = filt(load(a.log), a)
    if a.show or not (a.stats or a.anomalies or a.csv):
        print(f"=== ЗНАЙДЕНО ПОДІЙ: {len(events)} ===")
        for e in events[-30:]:
            print(f"{e['ts'][11:23]} {e['event']:15} {e.get('action', '-'):6} {e.get('proto', '-'):4} "
                  f"{e.get('src_ip', '-')}:{e.get('src_port', '-')} -> {e.get('dst_ip', '-')}:{e.get('dst_port', '-')}"
                  f" | {e.get('reason', '')}")
    if a.stats:
        stats(events)
    if a.anomalies:
        anomalies(events)
    if a.csv:
        cols = sorted({k for e in events for k in e})
        with open(a.csv, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader(); w.writerows(events)
        print(f"Експортовано {len(events)} подій у {a.csv}")


if __name__ == "__main__":
    main()
