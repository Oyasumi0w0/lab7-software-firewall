"""Запуск брандмауера: проксі-сервіси, Admin API і стеження за файлом правил."""
import argparse
import json
import signal
import sys
import threading

from firewall.eventlog import EventLog
from firewall.manager import RuleManager
from firewall.proxy import TCPProxy, UDPProxy
from firewall.admin_api import start_admin


def main():
    ap = argparse.ArgumentParser(description="Програмний брандмауер (user-space L3/L4 проксі)")
    ap.add_argument("--config", default="config.json")
    args = ap.parse_args()

    with open(args.config, encoding="utf-8") as f:
        cfg = json.load(f)

    lg = cfg.get("logging", {})
    log = EventLog(lg.get("jsonl", "logs/events.jsonl"), lg.get("db", "logs/events.db"),
                   lg.get("log_allowed", True))
    manager = RuleManager(cfg.get("rules_file", "rules.json"), log,
                          cfg.get("default_action", "allow"))
    manager.start_watcher()

    adm = cfg.get("admin", {})
    start_admin(adm.get("host", "127.0.0.1"), adm.get("port", 8081), manager, log, adm.get("token"))

    # я запускаю кожен сервіс в окремому потоці
    for s in cfg.get("services", []):
        cls = TCPProxy if s["proto"].upper() == "TCP" else UDPProxy
        kw = {"recheck": cfg.get("recheck_sessions", True)} if cls is TCPProxy else {}
        cls(s, manager.ruleset, log, **kw).start()
        print(f"[+] {s['name']}: {s['proto']} {s['listen_host']}:{s['listen_port']} -> "
              f"{s['target_host']}:{s['target_port']}")

    print(f"[+] Admin API: http://{adm.get('host', '127.0.0.1')}:{adm.get('port', 8081)}")
    print(f"[+] Правил завантажено: {len(manager.ruleset.rules)}, політика за замовчуванням: "
          f"{manager.ruleset.default_action}")
    print("[+] Брандмауер працює. Ctrl+C — зупинка.")
    sys.stdout.flush()

    stop = threading.Event()
    signal.signal(signal.SIGINT, lambda *a: stop.set())
    signal.signal(signal.SIGTERM, lambda *a: stop.set())
    stop.wait()
    manager.stop()
    print("[-] Зупинено.")


if __name__ == "__main__":
    main()
