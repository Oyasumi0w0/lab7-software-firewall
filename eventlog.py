"""Журнал подій: JSONL-файл для архіву і SQLite для швидкого пошуку."""
import json
import os
import sqlite3
import threading
from datetime import datetime, timezone

FIELDS = ("ts", "event", "service", "direction", "proto", "src_ip", "src_port",
          "dst_ip", "dst_port", "action", "rule_id", "reason", "bytes")


def now_iso():
    return datetime.now(timezone.utc).astimezone().isoformat(timespec="milliseconds")


class EventLog:
    def __init__(self, jsonl_path="logs/events.jsonl", db_path="logs/events.db", log_allowed=True):
        self.jsonl_path = jsonl_path
        self.db_path = db_path
        self.log_allowed = log_allowed
        self.lock = threading.Lock()
        for p in (jsonl_path, db_path):
            d = os.path.dirname(p)
            if d:
                os.makedirs(d, exist_ok=True)
        # одне з'єднання на весь процес, доступ я серіалізую замком
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self.db.execute("""CREATE TABLE IF NOT EXISTS events(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT, event TEXT, service TEXT, direction TEXT, proto TEXT,
            src_ip TEXT, src_port INTEGER, dst_ip TEXT, dst_port INTEGER,
            action TEXT, rule_id INTEGER, reason TEXT, bytes INTEGER)""")
        # індекси під типові запити пошуку
        for col in ("ts", "action", "src_ip", "dst_port", "proto", "rule_id"):
            self.db.execute(f"CREATE INDEX IF NOT EXISTS ix_{col} ON events({col})")
        self.db.commit()

    def write(self, **ev):
        if ev.get("action") == "allow" and not self.log_allowed and ev.get("event", "").endswith(("connect", "packet")):
            return
        ev.setdefault("ts", now_iso())
        rec = {k: ev.get(k) for k in FIELDS if ev.get(k) is not None}
        rec.update({k: v for k, v in ev.items() if k not in FIELDS})
        with self.lock:
            with open(self.jsonl_path, "a", encoding="utf-8") as f:
                f.write(json.dumps(rec, ensure_ascii=False) + "\n")
            self.db.execute(
                f"INSERT INTO events({','.join(FIELDS)}) VALUES({','.join('?' * len(FIELDS))})",
                [ev.get(k) for k in FIELDS])
            self.db.commit()

    def search(self, action=None, proto=None, src_ip=None, dst_port=None, rule_id=None,
               event=None, since=None, until=None, text=None, limit=100):
        """Я будую SQL-запит лише з тих фільтрів, які передані."""
        where, args = [], []
        for col, val in (("action", action), ("proto", proto and proto.upper()), ("src_ip", src_ip),
                         ("dst_port", dst_port), ("rule_id", rule_id), ("event", event)):
            if val not in (None, ""):
                where.append(f"{col} = ?")
                args.append(val)
        if since:
            where.append("ts >= ?"); args.append(since)
        if until:
            where.append("ts <= ?"); args.append(until)
        if text:
            where.append("reason LIKE ?"); args.append(f"%{text}%")
        sql = f"SELECT {','.join(FIELDS)} FROM events"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY id DESC LIMIT ?"
        args.append(int(limit))
        with self.lock:
            rows = self.db.execute(sql, args).fetchall()
        return [dict(zip(FIELDS, r)) for r in rows]

    def stats(self):
        with self.lock:
            q = self.db.execute
            return {
                "total": q("SELECT COUNT(*) FROM events").fetchone()[0],
                "by_action": dict(q("SELECT action, COUNT(*) FROM events WHERE action IS NOT NULL GROUP BY action").fetchall()),
                "by_proto": dict(q("SELECT proto, COUNT(*) FROM events WHERE proto IS NOT NULL GROUP BY proto").fetchall()),
                "top_denied_src": q("SELECT src_ip, COUNT(*) c FROM events WHERE action='deny' "
                                    "GROUP BY src_ip ORDER BY c DESC LIMIT 5").fetchall(),
                "top_rules": q("SELECT rule_id, COUNT(*) c FROM events WHERE rule_id IS NOT NULL "
                               "GROUP BY rule_id ORDER BY c DESC LIMIT 5").fetchall(),
            }
