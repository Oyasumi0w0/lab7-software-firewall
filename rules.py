"""Модель правила і таблиця правил брандмауера."""
import ipaddress
import threading
from dataclasses import dataclass, field, asdict

ACTIONS = ("allow", "deny")
PROTOS = ("TCP", "UDP", "ANY")
DIRECTIONS = ("in", "out", "any")


class RuleError(ValueError):
    """Помилка в описі правила."""


def parse_port(value):
    """Я перетворюю порт у діапазон (lo, hi). 0, "any" або "*" означають будь-який порт."""
    if value in (None, 0, "0", "any", "*", ""):
        return (0, 65535)
    if isinstance(value, int):
        lo = hi = value
    else:
        s = str(value).strip()
        if "-" in s:
            a, b = s.split("-", 1)
            lo, hi = int(a), int(b)
        else:
            lo = hi = int(s)
    if not (0 < lo <= hi <= 65535):
        raise RuleError(f"некоректний порт: {value}")
    return (lo, hi)


def port_to_str(rng):
    lo, hi = rng
    if (lo, hi) == (0, 65535):
        return "any"
    return str(lo) if lo == hi else f"{lo}-{hi}"


@dataclass
class Rule:
    id: int = 0
    action: str = "deny"
    src_ip_cidr: str = "0.0.0.0/0"
    dst_ip_cidr: str = "0.0.0.0/0"
    src_port: object = 0          # 0 = будь-який, 80, або "1000-2000"
    dst_port: object = 0
    proto: str = "TCP"            # TCP | UDP | ANY
    direction: str = "any"        # in | out | any
    priority: int = 100           # менше число = вищий пріоритет
    enabled: bool = True
    comment: str = ""
    # службові поля, я їх не зберігаю у файл
    _src_net: object = field(default=None, repr=False, compare=False)
    _dst_net: object = field(default=None, repr=False, compare=False)
    _sp: tuple = field(default=(0, 65535), repr=False, compare=False)
    _dp: tuple = field(default=(0, 65535), repr=False, compare=False)

    def __post_init__(self):
        self.validate()

    def validate(self):
        # я нормалізую поля і одразу ловлю помилки
        self.action = str(self.action).lower()
        self.proto = str(self.proto).upper()
        self.direction = str(self.direction).lower()
        if self.action not in ACTIONS:
            raise RuleError(f"action має бути {ACTIONS}")
        if self.proto not in PROTOS:
            raise RuleError(f"proto має бути {PROTOS}")
        if self.direction not in DIRECTIONS:
            raise RuleError(f"direction має бути {DIRECTIONS}")
        try:
            self._src_net = ipaddress.ip_network(self.src_ip_cidr, strict=False)
            self._dst_net = ipaddress.ip_network(self.dst_ip_cidr, strict=False)
        except ValueError as e:
            raise RuleError(f"некоректний CIDR: {e}")
        self.src_ip_cidr = str(self._src_net)
        self.dst_ip_cidr = str(self._dst_net)
        self._sp = parse_port(self.src_port)
        self._dp = parse_port(self.dst_port)
        self.src_port = port_to_str(self._sp)
        self.dst_port = port_to_str(self._dp)
        self.priority = int(self.priority)
        self.enabled = bool(self.enabled)

    def matches(self, pkt):
        """Я перевіряю, чи підходить пакет (dict) під правило."""
        if not self.enabled:
            return False
        if self.proto != "ANY" and self.proto != pkt["proto"]:
            return False
        if self.direction != "any" and self.direction != pkt["direction"]:
            return False
        try:
            if ipaddress.ip_address(pkt["src_ip"]) not in self._src_net:
                return False
            if ipaddress.ip_address(pkt["dst_ip"]) not in self._dst_net:
                return False
        except ValueError:
            return False
        if not (self._sp[0] <= pkt["src_port"] <= self._sp[1]):
            return False
        if not (self._dp[0] <= pkt["dst_port"] <= self._dp[1]):
            return False
        return True

    def sort_key(self):
        # спочатку пріоритет, потім хто раніше доданий
        return (self.priority, self.id)

    def to_dict(self):
        return {k: v for k, v in asdict(self).items() if not k.startswith("_")}

    def short(self):
        return (f"#{self.id} {self.action} {self.proto}/{self.direction} "
                f"{self.src_ip_cidr}:{self.src_port} -> {self.dst_ip_cidr}:{self.dst_port} "
                f"prio={self.priority}{'' if self.enabled else ' (вимкнено)'}")

    @classmethod
    def from_dict(cls, d):
        allowed = {k for k in cls.__dataclass_fields__ if not k.startswith("_")}
        unknown = set(d) - allowed
        if unknown:
            raise RuleError(f"невідомі поля: {sorted(unknown)}")
        return cls(**{k: d[k] for k in d if k in allowed})


class RuleSet:
    """Таблиця правил. Я захищаю її замком, бо її читають потоки проксі і пише API."""

    def __init__(self, rules=None, default_action="allow"):
        self.lock = threading.RLock()
        self.default_action = default_action
        self.rules = []
        self.next_id = 1
        self.version = 0
        for r in rules or []:
            self._insert(r)

    def _insert(self, r):
        if not r.id or any(x.id == r.id for x in self.rules):
            r.id = self.next_id
        self.next_id = max(self.next_id, r.id + 1)
        self.rules.append(r)
        self.rules.sort(key=Rule.sort_key)
        self.version += 1
        return r

    def add(self, r):
        with self.lock:
            return self._insert(r)

    def get(self, rid):
        with self.lock:
            return next((r for r in self.rules if r.id == rid), None)

    def remove(self, rid):
        with self.lock:
            before = len(self.rules)
            self.rules = [r for r in self.rules if r.id != rid]
            changed = len(self.rules) != before
            if changed:
                self.version += 1
            return changed

    def update(self, rid, changes):
        """Я змінюю правило через копію, щоб невдала зміна не зіпсувала таблицю."""
        with self.lock:
            old = self.get(rid)
            if old is None:
                return None
            data = old.to_dict()
            data.update(changes)
            data["id"] = rid
            new = Rule.from_dict(data)
            self.rules = [new if r.id == rid else r for r in self.rules]
            self.rules.sort(key=Rule.sort_key)
            self.version += 1
            return new

    def replace_all(self, rules, default_action=None):
        with self.lock:
            self.rules, self.next_id = [], 1
            for r in rules:
                self._insert(r)
            if default_action:
                self.default_action = default_action
            self.version += 1

    def snapshot(self):
        with self.lock:
            return list(self.rules)

    def decide(self, pkt):
        """Я беру перше ввімкнене правило за пріоритетом. Нема збігів — політика за замовчуванням."""
        with self.lock:
            for r in self.rules:
                if r.matches(pkt):
                    return r.action, r, f"правило #{r.id} ({r.action}, prio={r.priority})"
            return self.default_action, None, f"політика за замовчуванням ({self.default_action})"

    def to_list(self):
        with self.lock:
            return [r.to_dict() for r in self.rules]
