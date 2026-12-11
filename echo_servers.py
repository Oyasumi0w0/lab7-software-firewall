"""Тестові сервери-цілі: TCP echo на 9001 і 9002, UDP echo на 9003."""
import socket
import threading


def tcp_echo(port, name):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port)); s.listen(50)
    print(f"[{name}] TCP echo слухає 127.0.0.1:{port}", flush=True)
    while True:
        c, _ = s.accept()
        def serve(c=c):
            with c:
                while (d := c.recv(4096)):
                    c.sendall(f"[{name}] ".encode() + d)
        threading.Thread(target=serve, daemon=True).start()


def udp_echo(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(("127.0.0.1", port))
    print(f"[dns] UDP echo слухає 127.0.0.1:{port}", flush=True)
    while True:
        d, a = s.recvfrom(4096)
        s.sendto(b"[dns] " + d, a)


if __name__ == "__main__":
    threading.Thread(target=tcp_echo, args=(9001, "web"), daemon=True).start()
    threading.Thread(target=tcp_echo, args=(9002, "db"), daemon=True).start()
    udp_echo(9003)
