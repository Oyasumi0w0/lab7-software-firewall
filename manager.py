"""Керування правилами: завантаження, збереження, гаряче перезавантаження."""
import json
import os
import threading
import time

from .rules import Rule, RuleSet, RuleError
from . import conflicts


class RuleManager:
    def __init__(self, rules_path, eventlog, default_action="allow", watch_interval=1.0):
        self.rules_path = rules_path
        self.log = eventlog
        self.ruleset = RuleSet(default_action=default_action)
        self.watch_interval = watch_interval
        self._mtime = 0
        self._stop = threading.Event()
        self.load(reason="старт")

    # ---------- файл правил ----------
    def load(self, reason="reload"):
        """Я читаю rules.json і заміняю таблицю цілком. Проксі продовжують працювати."""
        if not os.path.exists(self.rules_path):
            self.save()
        with open(self.rules_path, encoding="utf-8") as f:
            data = json.load(f)
        rules = [Rule.from_dict(r) for r in data.get("rules", [])]
        self.ruleset.replace_all(rules, data.get("default_action"))
        self._mtime = os.path.getmtime(self.rules_path)
        self.log.write(event="rules.reload", reason=f"{reason}: завантажено {len(rules)} правил")
        return len(rules)

    def save(self):
        """Я пишу у тимчасовий файл і перейменовую його, щоб файл не був напівзаписаним."""
        data = {"default_action": self.ruleset.default_action, "rules": self.ruleset.to_list()}
        tmp = self.rules_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, self.rules_path)
        self._mtime = os.path.getmtime(self.rules_path)

    def start_watcher(self):
        """Я стежу за зміною rules.json, якщо його відредагували вручну."""
        def loop():
            while not self._stop.wait(self.watch_interval):
                try:
                    m = os.path.getmtime(self.rules_path)
                    if m != self._mtime:
                        self.load(reason="файл змінено")
                except (OSError, ValueError, RuleError) as e:
                    self.log.write(event="rules.error", reason=f"не вдалося перечитати файл: {e}")
                    self._mtime = os.path.getmtime(self.rules_path)
        threading.Thread(target=loop, daemon=True, name="rules-watcher").start()

    def stop(self):
        self._stop.set()

    # ---------- операції API ----------
    def add(self, data, force=False):
        with self.ruleset.lock:
            rule = Rule.from_dict({k: v for k, v in data.items() if k not in ("id", "force")})
            rule.id = self.ruleset.next_id
            issues = conflicts.check_new(rule, self.ruleset.snapshot())
            if conflicts.blocking(issues) and not force:
                return None, issues
            self.ruleset.add(rule)
            self.save()
        self.log.write(event="rule.add", rule_id=rule.id, reason=rule.short())
        return rule, issues

    def update(self, rid, changes):
        with self.ruleset.lock:
            rule = self.ruleset.update(rid, changes)
            if rule is None:
                return None, []
            issues = [i for i in conflicts.analyze(self.ruleset.snapshot()) if rid in i["rule_ids"]]
            self.save()
        self.log.write(event="rule.update", rule_id=rid, reason=f"{changes} -> {rule.short()}")
        return rule, issues

    def delete(self, rid):
        with self.ruleset.lock:
            ok = self.ruleset.remove(rid)
            if ok:
                self.save()
        if ok:
            self.log.write(event="rule.delete", rule_id=rid, reason="правило видалено")
        return ok

    def set_enabled(self, rid, enabled):
        return self.update(rid, {"enabled": enabled})

    def conflicts(self, include_disabled=False):
        return conflicts.analyze(self.ruleset.snapshot(), include_disabled)
