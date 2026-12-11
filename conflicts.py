"""Виявлення конфліктних і дубльованих правил."""
from .rules import Rule

# рівень серйозності для кожного типу
SEVERITY = {
    "duplicate": "error",       # точний дублікат
    "contradiction": "error",   # ті самі умови, різні дії
    "shadowed": "warning",      # правило ніколи не спрацює, бо вище є ширше з іншою дією
    "ambiguous": "warning",     # перетин, однаковий пріоритет, різні дії
    "redundant": "info",        # правило зайве, вище є ширше з тією самою дією
    "overlap": "info",          # перетин з різними діями, вирішується пріоритетом
}

ADVICE = {
    "duplicate": "видалити один із записів",
    "contradiction": "залишити одне правило або змінити умови",
    "shadowed": "підняти пріоритет вужчого правила (менше число) або звузити ширше",
    "ambiguous": "задати різні пріоритети, щоб порядок був явним",
    "redundant": "правило можна видалити, воно нічого не змінює",
    "overlap": "перевірити, що порядок пріоритетів саме такий, як задумано",
}


def _match_fields(r):
    return (r.src_ip_cidr, r.dst_ip_cidr, r._sp, r._dp, r.proto, r.direction)


def _proto_overlap(a, b):
    return a.proto == "ANY" or b.proto == "ANY" or a.proto == b.proto


def _dir_overlap(a, b):
    return a.direction == "any" or b.direction == "any" or a.direction == b.direction


def _range_overlap(x, y):
    return x[0] <= y[1] and y[0] <= x[1]


def _range_in(inner, outer):
    return outer[0] <= inner[0] and inner[1] <= outer[1]


def _net_overlap(a, b):
    return a.version == b.version and a.overlaps(b)


def _net_in(inner, outer):
    return inner.version == outer.version and inner.subnet_of(outer)


def overlaps(a: Rule, b: Rule):
    """Я перевіряю, чи існує хоча б один пакет, що підходить під обидва правила."""
    return (_proto_overlap(a, b) and _dir_overlap(a, b)
            and _net_overlap(a._src_net, b._src_net) and _net_overlap(a._dst_net, b._dst_net)
            and _range_overlap(a._sp, b._sp) and _range_overlap(a._dp, b._dp))


def covers(a: Rule, b: Rule):
    """Я перевіряю, чи правило a повністю покриває правило b."""
    return ((a.proto == "ANY" or a.proto == b.proto)
            and (a.direction == "any" or a.direction == b.direction)
            and _net_in(b._src_net, a._src_net) and _net_in(b._dst_net, a._dst_net)
            and _range_in(b._sp, a._sp) and _range_in(b._dp, a._dp))


def classify(first: Rule, second: Rule):
    """first стоїть у таблиці вище (спрацьовує раніше). Повертаю тип проблеми або None."""
    if _match_fields(first) == _match_fields(second):
        return "duplicate" if first.action == second.action else "contradiction"
    if not overlaps(first, second):
        return None
    if covers(first, second):
        return "redundant" if first.action == second.action else "shadowed"
    if first.action != second.action:
        return "ambiguous" if first.priority == second.priority else "overlap"
    return None


def _issue(kind, first, second):
    return {
        "type": kind,
        "severity": SEVERITY[kind],
        "rule_ids": [first.id, second.id],
        "winner": first.id,
        "message": f"{kind}: #{first.id} ({first.action}) та #{second.id} ({second.action})",
        "advice": ADVICE[kind],
    }


def analyze(rules, include_disabled=False):
    """Я порівнюю всі пари правил у порядку застосування."""
    active = sorted((r for r in rules if include_disabled or r.enabled), key=Rule.sort_key)
    issues = []
    for i, a in enumerate(active):
        for b in active[i + 1:]:
            kind = classify(a, b)
            if kind:
                issues.append(_issue(kind, a, b))
    return issues


def check_new(new: Rule, rules):
    """Я перевіряю нове правило проти наявних ще до додавання."""
    issues = []
    for r in rules:
        if r.id == new.id:
            continue
        first, second = (r, new) if r.sort_key() <= (new.priority, new.id or 10**9) else (new, r)
        kind = classify(first, second)
        if kind:
            issues.append(_issue(kind, first, second))
    return issues


def blocking(issues):
    """Помилки рівня error не дозволяють додати правило без force=true."""
    return [i for i in issues if i["severity"] == "error"]
