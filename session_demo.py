"""Демо: активна TCP-сесія розривається, щойно нове правило її забороняє."""
import socket
import subprocess
import sys
import time

s = socket.create_connection(("127.0.0.1", 8080))
s.sendall(b"hello-1")
print("Сесія відкрита, відповідь:", s.recv(100).decode())
# я додаю правило, не закриваючи з'єднання
cmd = [sys.executable, "fwctl.py", "add", "deny", "--proto", "TCP", "--dport", "8080", "--dir", "in",
       "--prio", "5", "--comment", "аварійне закриття web"]
print(subprocess.run(cmd, capture_output=True, text=True).stdout.strip())
time.sleep(1)
try:
    s.sendall(b"hello-2")
    data = s.recv(100)
except OSError:
    data = b""
print("Після зміни правил:", data.decode() if data else "з'єднання закрито брандмауером")
