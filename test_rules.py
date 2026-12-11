"""Тести моделі правил і порядку їх застосування."""
import unittest
from firewall.rules import Rule, RuleSet, RuleError


def pkt(src="10.0.0.5", dst="127.0.0.1", sport=40000, dport=8080, proto="TCP", direction="in"):
    return {"src_ip": src, "dst_ip": dst, "src_port": sport, "dst_port": dport,
            "proto": proto, "direction": direction}


class TestRule(unittest.TestCase):
    def test_validation(self):
        with self.assertRaises(RuleError):
            Rule(action="drop")
        with self.assertRaises(RuleError):
            Rule(src_ip_cidr="300.1.1.1/32")
        with self.assertRaises(RuleError):
            Rule(dst_port="70000")

    def test_port_range_and_cidr(self):
        r = Rule(action="deny", src_ip_cidr="10.0.0.0/24", dst_port="8000-8100")
        self.assertTrue(r.matches(pkt()))
        self.assertFalse(r.matches(pkt(src="10.0.1.5")))
        self.assertFalse(r.matches(pkt(dport=9000)))

    def test_proto_any_and_direction(self):
        r = Rule(action="deny", proto="ANY", direction="out")
        self.assertTrue(r.matches(pkt(proto="UDP", direction="out")))
        self.assertFalse(r.matches(pkt(direction="in")))

    def test_disabled_rule_ignored(self):
        self.assertFalse(Rule(action="deny", enabled=False).matches(pkt()))


class TestRuleSet(unittest.TestCase):
    def test_priority_wins(self):
        rs = RuleSet([Rule(action="deny", dst_port=8080, priority=50),
                      Rule(action="allow", dst_port=8080, priority=10)])
        action, rule, _ = rs.decide(pkt())
        self.assertEqual(action, "allow")
        self.assertEqual(rule.priority, 10)

    def test_same_priority_first_added_wins(self):
        rs = RuleSet([Rule(action="deny", priority=10), Rule(action="allow", priority=10)])
        self.assertEqual(rs.decide(pkt())[0], "deny")

    def test_default_policy(self):
        rs = RuleSet(default_action="deny")
        action, rule, reason = rs.decide(pkt())
        self.assertEqual((action, rule), ("deny", None))
        self.assertIn("замовчуванням", reason)

    def test_update_and_remove(self):
        rs = RuleSet([Rule(action="deny", dst_port=8080)])
        rs.update(1, {"enabled": False})
        self.assertEqual(rs.decide(pkt())[0], "allow")
        with self.assertRaises(RuleError):
            rs.update(1, {"action": "bad"})
        self.assertEqual(rs.get(1).action, "deny")  # невдала зміна не псує правило
        self.assertTrue(rs.remove(1))
        self.assertEqual(rs.rules, [])


if __name__ == "__main__":
    unittest.main()
