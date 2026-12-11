"""Демо-клієнт: надсилаю TCP або UDP повідомлення через брандмауер."""
import argparse
import socket


def tcp(host, port, msg, src):
    s = socket.socket()
    s.settimeout(2)
    if src:
        s.bind((src, 0))  # я обираю адресу-джерело, напр. 127.0.0.66
    try:
        s.connect((host, port))
        s.sendall(msg.encode())
        data = s.recv(4096)
        if not data:
            return "ВІДХИЛЕНО (з'єднання розірвано брандмауером)"
        return "OK: " + data.decode()
    except (ConnectionResetError, BrokenPipeError):
        return "ВІДХИЛЕНО (з'єднання скинуто)"
    except socket.timeout:
        return "ТАЙМАУТ (відповіді немає)"
    finally:
        s.close()


def udp(host, port, msg, src):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(1.5)
    if src:
        s.bind((src, 0))
    s.sendto(msg.encode(), (host, port))
    try:
        data, _ = s.recvfrom(4096)
        return "OK: " + data.decode()
    except socket.timeout:
        return "ВІДХИЛЕНО (датаграму відкинуто, відповіді немає)"
    finally:
        s.close()


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("proto", choices=["tcp", "udp"])
    ap.add_argument("port", type=int)
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--src", help="IP-джерело (127.0.0.x)")
    ap.add_argument("--msg", default="hello")
    a = ap.parse_args()
    fn = tcp if a.proto == "tcp" else udp
    src = a.src or "127.0.0.1"
    print(f"{a.proto.upper()} {src} -> {a.host}:{a.port} «{a.msg}»: {fn(a.host, a.port, a.msg, a.src)}")
