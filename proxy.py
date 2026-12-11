"""TCP/UDP проксі, які пропускають трафік лише після перевірки правил."""
import select
import socket
import threading
import time


def resolve(host):
    return socket.gethostbyname(host)


class Inspector:
    """Я перевіряю з'єднання у два етапи: in (клієнт -> сервіс) і out (сервіс -> ціль)."""

    def __init__(self, ruleset, log, service):
        self.ruleset = ruleset
        self.log = log
        self.svc = service

    def check(self, proto, client, local, target):
        pkt_in = {"proto": proto, "direction": "in", "src_ip": client[0], "src_port": client[1],
                  "dst_ip": local[0], "dst_port": local[1]}
        action, rule, reason = self.ruleset.decide(pkt_in)
        if action == "allow":
            pkt_out = {"proto": proto, "direction": "out", "src_ip": client[0], "src_port": client[1],
                       "dst_ip": target[0], "dst_port": target[1]}
            action, rule, reason = self.ruleset.decide(pkt_out)
            direction, dst = "out", target
        else:
            direction, dst = "in", local
        return action, rule, reason, direction, dst

    def record(self, event, proto, client, dst, action, rule, reason, direction, nbytes=None):
        # dst — точка, на якій прийнято рішення: порт сервісу (in) або ціль (out)
        self.log.write(event=event, service=self.svc["name"], direction=direction, proto=proto,
                       src_ip=client[0], src_port=client[1], dst_ip=dst[0], dst_port=dst[1],
                       action=action, rule_id=rule.id if rule else None, reason=reason, bytes=nbytes)


class TCPProxy(threading.Thread):
    def __init__(self, service, ruleset, log, recheck=True):
        super().__init__(daemon=True, name=f"tcp-{service['listen_port']}")
        self.svc = service
        self.ruleset = ruleset
        self.insp = Inspector(ruleset, log, service)
        self.recheck = recheck
        self.target = (resolve(service["target_host"]), int(service["target_port"]))
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((service["listen_host"], int(service["listen_port"])))
        self.sock.listen(128)

    def run(self):
        while True:
            conn, client = self.sock.accept()
            threading.Thread(target=self.handle, args=(conn, client), daemon=True).start()

    def handle(self, conn, client):
        local = conn.getsockname()
        action, rule, reason, direction, dst = self.insp.check("TCP", client, local, self.target)
        self.insp.record("tcp.connect", "TCP", client, dst, action, rule, reason, direction)
        if action != "allow":
            # я закриваю з'єднання одразу, клієнт бачить розрив
            conn.close()
            return
        try:
            up = socket.create_connection(self.target, timeout=5)
        except OSError as e:
            self.insp.record("tcp.error", "TCP", client, self.target, "error", None, str(e), "out")
            conn.close()
            return
        self.pump(conn, up, client, local)

    def pump(self, conn, up, client, local):
        """Я пересилаю дані в обидва боки і після зміни правил перевіряю сесію ще раз."""
        version = self.ruleset.version
        total = 0
        socks = [conn, up]
        try:
            while True:
                r, _, _ = select.select(socks, [], [], 0.5)
                if self.recheck and self.ruleset.version != version:
                    version = self.ruleset.version
                    action, rule, reason, direction, dst = self.insp.check("TCP", client, local, self.target)
                    if action != "allow":
                        self.insp.record("tcp.terminated", "TCP", client, dst, action, rule,
                                         "сесію розірвано після зміни правил: " + reason, direction, total)
                        return
                for s in r:
                    data = s.recv(65536)
                    if not data:
                        return
                    (up if s is conn else conn).sendall(data)
                    total += len(data)
        except OSError:
            pass
        finally:
            conn.close()
            up.close()


class UDPProxy(threading.Thread):
    IDLE = 30  # секунд без трафіку до закриття сесії

    def __init__(self, service, ruleset, log):
        super().__init__(daemon=True, name=f"udp-{service['listen_port']}")
        self.svc = service
        self.insp = Inspector(ruleset, log, service)
        self.target = (resolve(service["target_host"]), int(service["target_port"]))
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((service["listen_host"], int(service["listen_port"])))
        self.sessions = {}  # клієнт -> [upstream-сокет, час останнього пакета]

    def run(self):
        while True:
            socks = [self.sock] + [s[0] for s in self.sessions.values()]
            r, _, _ = select.select(socks, [], [], 1.0)
            for s in r:
                if s is self.sock:
                    self.from_client()
                else:
                    self.from_target(s)
            self.cleanup()

    def from_client(self):
        data, client = self.sock.recvfrom(65535)
        local = self.sock.getsockname()
        if local[0] == "0.0.0.0":
            local = ("127.0.0.1", local[1])
        action, rule, reason, direction, dst = self.insp.check("UDP", client, local, self.target)
        self.insp.record("udp.packet", "UDP", client, dst, action, rule, reason, direction, len(data))
        if action != "allow":
            return  # датаграму я просто відкидаю
        sess = self.sessions.get(client)
        if sess is None:
            up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            up.connect(self.target)
            sess = self.sessions[client] = [up, 0]
        sess[1] = time.time()
        sess[0].send(data)

    def from_target(self, up):
        for client, sess in list(self.sessions.items()):
            if sess[0] is up:
                try:
                    data = up.recv(65535)
                    self.sock.sendto(data, client)
                except OSError:
                    pass
                return

    def cleanup(self):
        now = time.time()
        for client, sess in list(self.sessions.items()):
            if now - sess[1] > self.IDLE:
                sess[0].close()
                del self.sessions[client]
