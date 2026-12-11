"""Тести виявлення конфліктів і дублікатів."""
import unittest
from firewall.rules import Rule
from firewall.conflicts import analyze, check_new, blocking


def R(id, **kw):
    kw.setdefault("priority", 100)
    return Rule(id=id, **kw)


class TestConflicts(unittest.TestCase):
    def kinds(self, rules):
        return [i["type"] for i in analyze(rules)]

    def test_duplicate(self):
        self.assertEqual(self.kinds([R(1, action="deny", dst_port=80), R(2, action="deny", dst_port=80)]),
                         ["duplicate"])

    def test_contradiction(self):
        self.assertEqual(self.kinds([R(1, action="deny", dst_port=80), R(2, action="allow", dst_port=80)]),
                         ["contradiction"])

    def test_shadowed(self):
        # ширше правило з вищим пріоритетом ховає вужче
        rules = [R(1, action="deny", dst_ip_cidr="10.0.0.0/8", priority=10),
                 R(2, action="allow", dst_ip_cidr="10.1.2.3/32", dst_port=22, priority=20)]
        self.assertEqual(self.kinds(rules), ["shadowed"])

    def test_redundant(self):
        rules = [R(1, action="deny", proto="ANY", priority=10), R(2, action="deny", dst_port=443, priority=20)]
        self.assertEqual(self.kinds(rules), ["redundant"])

    def test_overlap_and_ambiguous(self):
        a = dict(src_ip_cidr="10.0.0.0/24", dst_port="1-1000")
        b = dict(src_ip_cidr="10.0.0.128/25", dst_port="500-2000")
        self.assertEqual(self.kinds([R(1, action="deny", priority=10, **a), R(2, action="allow", priority=20, **b)]),
                         ["overlap"])
        self.assertEqual(self.kinds([R(1, action="deny", priority=10, **a), R(2, action="allow", priority=10, **b)]),
                         ["ambiguous"])

    def test_no_conflict(self):
        self.assertEqual(self.kinds([R(1, action="deny", proto="TCP"), R(2, action="allow", proto="UDP")]), [])

    def test_disabled_ignored_by_default(self):
        rules = [R(1, action="deny", dst_port=80), R(2, action="allow", dst_port=80, enabled=False)]
        self.assertEqual(self.kinds(rules), [])

    def test_check_new_blocking(self):
        existing = [R(1, action="deny", dst_port=80)]
        new = Rule(id=2, action="deny", dst_port=80)
        self.assertTrue(blocking(check_new(new, existing)))


if __name__ == "__main__":
    unittest.main()
