"""Інтеграційний тест: запускаю справжній брандмауер і перевіряю сценарії через API."""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
import urllib.error

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
API = "http://127.0.0.1:18081"
TOKEN = "test-token"


def api(method, path, data=None):
    req = urllib.request.Request(API + path, method=method,
                                 data=json.dumps(data).encode() if data is not None else None,
                                 headers={"Content-Type": "application/json", "X-Admin-Token": TOKEN})
    try:
        with urllib.request.urlopen(req, timeout=3) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def tcp_send(port, msg=b"ping", src="127.0.0.1"):
    s = socket.socket(); s.settimeout(2); s.bind((src, 0))
    try:
        s.connect(("127.0.0.1", port)); s.sendall(msg)
        return s.recv(100)
    except OSError:
        return b""
    finally:
        s.close()


def udp_send(port, msg=b"q"):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.settimeout(1)
    s.sendto(msg, ("127.0.0.1", port))
    try:
        return s.recvfrom(100)[0]
    except socket.timeout:
        return b""
    finally:
        s.close()


class TestFirewall(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cfg = {
            "admin": {"host": "127.0.0.1", "port": 18081, "token": TOKEN},
            "logging": {"jsonl": f"{cls.tmp}/ev.jsonl", "db": f"{cls.tmp}/ev.db"},
            "rules_file": f"{cls.tmp}/rules.json", "default_action": "allow",
            "services": [
                {"name": "web", "proto": "TCP", "listen_host": "127.0.0.1", "listen_port": 18080,
                 "target_host": "127.0.0.1", "target_port": 19001},
                {"name": "dns", "proto": "UDP", "listen_host": "127.0.0.1", "listen_port": 15353,
                 "target_host": "127.0.0.1", "target_port": 19003}]}
        with open(f"{cls.tmp}/cfg.json", "w") as f:
            json.dump(cfg, f)
        # прості цілі: TCP echo і UDP echo
        echo = ("import socket,threading\n"
                "t=socket.socket();t.setsockopt(1,2,1);t.bind(('127.0.0.1',19001));t.listen()\n"
                "u=socket.socket(2,2);u.bind(('127.0.0.1',19003))\n"
                "def tl():\n while True:\n  c,_=t.accept()\n  threading.Thread(target=lambda c=c:[c.sendall(d) for d in iter(lambda:c.recv(100),b'')],daemon=True).start()\n"
                "threading.Thread(target=tl,daemon=True).start()\n"
                "while True:\n d,a=u.recvfrom(100);u.sendto(d,a)\n")
        cls.echo = subprocess.Popen([sys.executable, "-c", echo])
        cls.fw = subprocess.Popen([sys.executable, "firewall.py", "--config", f"{cls.tmp}/cfg.json"],
                                  cwd=ROOT, stdout=subprocess.DEVNULL)
        for _ in range(50):
            try:
                api("GET", "/health"); break
            except OSError:
                time.sleep(0.1)

    @classmethod
    def tearDownClass(cls):
        cls.fw.terminate(); cls.echo.terminate()
        cls.fw.wait(); cls.echo.wait()
        shutil.rmtree(cls.tmp)

    def setUp(self):
        for r in api("GET", "/rules")[1]["rules"]:
            api("DELETE", f"/rules/{r['id']}")

    def test_01_auth(self):
        req = urllib.request.Request(API + "/rules")
        with self.assertRaises(urllib.error.HTTPError) as cm:
            urllib.request.urlopen(req)
        self.assertEqual(cm.exception.code, 401)

    def test_02_deny_then_allow_hot(self):
        self.assertEqual(tcp_send(18080), b"ping")
        code, res = api("POST", "/rules", {"action": "deny", "proto": "TCP", "dst_port": 18080,
                                           "direction": "in", "priority": 50})
        self.assertEqual(code, 201)
        self.assertEqual(tcp_send(18080), b"")
        code, _ = api("POST", "/rules", {"action": "allow", "proto": "TCP", "dst_port": 18080,
                                         "direction": "in", "src_ip_cidr": "127.0.0.1/32", "priority": 10})
        self.assertEqual(code, 201)
        self.assertEqual(tcp_send(18080), b"ping")
        # інше джерело все ще блокується правилом deny
        self.assertEqual(tcp_send(18080, src="127.0.0.66"), b"")

    def test_03_disable_and_delete(self):
        _, res = api("POST", "/rules", {"action": "deny", "proto": "TCP", "dst_port": 18080, "direction": "in"})
        rid = res["id"]
        self.assertEqual(tcp_send(18080), b"")
        api("POST", f"/rules/{rid}/disable")
        self.assertEqual(tcp_send(18080), b"ping")
        api("POST", f"/rules/{rid}/enable")
        self.assertEqual(tcp_send(18080), b"")
        self.assertEqual(api("DELETE", f"/rules/{rid}")[0], 200)
        self.assertEqual(tcp_send(18080), b"ping")

    def test_04_udp_and_outbound(self):
        self.assertEqual(udp_send(15353), b"q")
        api("POST", "/rules", {"action": "deny", "proto": "UDP", "dst_port": 19003, "direction": "out"})
        self.assertEqual(udp_send(15353), b"")

    def test_05_conflicts(self):
        body = {"action": "deny", "proto": "TCP", "dst_port": 18080, "priority": 20}
        self.assertEqual(api("POST", "/rules", body)[0], 201)
        code, res = api("POST", "/rules", body)
        self.assertEqual(code, 409)
        self.assertEqual(res["issues"][0]["type"], "duplicate")
        code, res = api("POST", "/rules", dict(body, action="allow"))
        self.assertEqual((code, res["issues"][0]["type"]), (409, "contradiction"))
        code, res = api("POST", "/rules?force=1", dict(body, action="allow"))
        self.assertEqual(code, 201)
        self.assertGreaterEqual(api("GET", "/conflicts")[1]["count"], 1)

    def test_06_logs_search(self):
        api("POST", "/rules", {"action": "deny", "proto": "TCP", "dst_port": 18080, "direction": "in",
                               "comment": "log-test"})
        tcp_send(18080)
        code, res = api("GET", "/logs?action=deny&proto=TCP&limit=5")
        self.assertEqual(code, 200)
        self.assertGreaterEqual(res["count"], 1)
        self.assertEqual(res["events"][0]["action"], "deny")

    def test_07_session_terminated_on_change(self):
        s = socket.socket(); s.settimeout(3)
        s.connect(("127.0.0.1", 18080)); s.sendall(b"a")
        self.assertEqual(s.recv(10), b"a")
        api("POST", "/rules", {"action": "deny", "proto": "TCP", "dst_port": 18080, "direction": "in"})
        time.sleep(1)
        try:
            s.sendall(b"b")
            self.assertEqual(s.recv(10), b"")
        except OSError:
            pass
        s.close()

    def test_08_bad_rule(self):
        code, res = api("POST", "/rules", {"action": "drop"})
        self.assertEqual(code, 400)


if __name__ == "__main__":
    unittest.main()
