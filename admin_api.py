"""REST API для керування правилами без перезапуску брандмауера."""
import json
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

from .rules import RuleError


def make_handler(manager, log, token=None):
    class Admin(BaseHTTPRequestHandler):
        server_version = "Lab7Firewall/1.0"

        def log_message(self, fmt, *args):
            pass  # я не засмічую консоль, усе важливе йде в журнал

        # ---------- допоміжне ----------
        def send(self, code, payload):
            body = json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def body(self):
            n = int(self.headers.get("Content-Length") or 0)
            return json.loads(self.rfile.read(n) or b"{}")

        def authorized(self):
            if not token or self.headers.get("X-Admin-Token") == token:
                return True
            self.send(401, {"error": "unauthorized"})
            return False

        def route(self, method):
            if not self.authorized():
                return
            u = urlparse(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            p = u.path.rstrip("/") or "/"
            try:
                for m, pattern, fn in ROUTES:
                    mt = re.fullmatch(pattern, p)
                    if m == method and mt:
                        return fn(self, q, *mt.groups())
                self.send(404, {"error": "not_found", "path": p})
            except (RuleError, ValueError, KeyError, json.JSONDecodeError) as e:
                self.send(400, {"error": "bad_request", "detail": str(e)})

        def do_GET(self): self.route("GET")
        def do_POST(self): self.route("POST")
        def do_PATCH(self): self.route("PATCH")
        def do_DELETE(self): self.route("DELETE")

        # ---------- обробники ----------
        def h_health(self, q):
            rs = manager.ruleset
            self.send(200, {"status": "ok", "rules": len(rs.rules), "version": rs.version,
                            "default_action": rs.default_action})

        def h_rules(self, q):
            self.send(200, {"default_action": manager.ruleset.default_action, "rules": manager.ruleset.to_list()})

        def h_rule(self, q, rid):
            r = manager.ruleset.get(int(rid))
            self.send(200 if r else 404, r.to_dict() if r else {"error": "not_found"})

        def h_add(self, q):
            data = self.body()
            force = str(q.get("force", data.get("force", ""))).lower() in ("1", "true", "yes")
            rule, issues = manager.add(data, force=force)
            if rule is None:
                return self.send(409, {"error": "conflict", "issues": issues,
                                       "hint": "додайте ?force=1, щоб усе одно зберегти правило"})
            self.send(201, {"id": rule.id, "rule": rule.to_dict(), "warnings": issues})

        def h_patch(self, q, rid):
            rule, issues = manager.update(int(rid), self.body())
            if rule is None:
                return self.send(404, {"error": "not_found"})
            self.send(200, {"rule": rule.to_dict(), "warnings": issues})

        def h_delete(self, q, rid):
            ok = manager.delete(int(rid))
            self.send(200 if ok else 404, {"deleted": ok, "id": int(rid)})

        def h_toggle(self, q, rid, state):
            rule, issues = manager.set_enabled(int(rid), state == "enable")
            if rule is None:
                return self.send(404, {"error": "not_found"})
            self.send(200, {"rule": rule.to_dict(), "warnings": issues})

        def h_conflicts(self, q):
            issues = manager.conflicts(include_disabled=q.get("all") in ("1", "true"))
            self.send(200, {"count": len(issues), "issues": issues})

        def h_reload(self, q):
            n = manager.load(reason="API /reload")
            self.send(200, {"reloaded": True, "rules": n})

        def h_logs(self, q):
            num = lambda k: int(q[k]) if q.get(k) else None
            rows = log.search(action=q.get("action"), proto=q.get("proto"), src_ip=q.get("src"),
                              dst_port=num("dst_port"), rule_id=num("rule"), event=q.get("event"),
                              since=q.get("since"), until=q.get("until"), text=q.get("q"),
                              limit=int(q.get("limit", 50)))
            self.send(200, {"count": len(rows), "events": rows})

        def h_stats(self, q):
            self.send(200, log.stats())

    ROUTES = [
        ("GET", r"/health", Admin.h_health),
        ("GET", r"/rules", Admin.h_rules),
        ("GET", r"/rules/(\d+)", Admin.h_rule),
        ("POST", r"/rules", Admin.h_add),
        ("PATCH", r"/rules/(\d+)", Admin.h_patch),
        ("DELETE", r"/rules/(\d+)", Admin.h_delete),
        ("POST", r"/rules/(\d+)/(enable|disable)", Admin.h_toggle),
        ("GET", r"/conflicts", Admin.h_conflicts),
        ("POST", r"/reload", Admin.h_reload),
        ("GET", r"/logs", Admin.h_logs),
        ("GET", r"/stats", Admin.h_stats),
    ]
    return Admin


def start_admin(host, port, manager, log, token=None):
    srv = ThreadingHTTPServer((host, port), make_handler(manager, log, token))
    threading.Thread(target=srv.serve_forever, daemon=True, name="admin-api").start()
    return srv
