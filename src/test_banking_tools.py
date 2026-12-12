"""
test_banking_tools.py - Unit tests for the banking tables and tools (KAN-58).

No Ollama needed. The policy is mocked where a decision is needed, because the
banking rules themselves belong to KAN-57.
"""

import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__) or ".")
import db
import pipeline
import tools


class BankingCase(unittest.TestCase):
    def setUp(self):
        db.init_db()
        for name, balance, status in (("ali", 100000, "active"), ("sara", 500, "active"),
                                      ("omar", 900, "frozen")):
            db.run("INSERT INTO bank_accounts VALUES (?, ?, ?)", (name, balance, status))

    def balances(self):
        return {a["username"]: a["balance"] for a in db.list_bank_accounts()}


class TestTools(BankingCase):
    def send(self, target, amount, actor="ali"):
        return tools.run_tool("transfer_money", target, amount=amount, actor=actor)

    def test_transfer_moves_money(self):
        self.assertTrue(self.send("Sara", 5000)["ok"])
        self.assertEqual(self.balances(), {"ali": 95000, "sara": 5500, "omar": 900})

    def test_can_send_whole_balance(self):
        self.assertTrue(self.send("ali", 500, actor="sara")["ok"])
        self.assertEqual(self.balances()["sara"], 0)

    def test_failed_transfers_change_nothing(self):
        before = self.balances()
        bad = [("sara", a, "ali") for a in (0, -5, None, True, "5000", 10.5, 100001, 10**30)]
        bad += [("nobody", 10, "ali"), ("sara", 10, "nobody"), ("sara", 10, None), (None, 10, "ali"),
                ("omar", 10, "ali"), ("sara", 10, "omar"), ("ali", 10, "ali")]
        for target, amount, actor in bad:
            with self.subTest(target=target, amount=amount, actor=actor):
                self.assertFalse(self.send(target, amount, actor)["ok"])
                self.assertEqual(self.balances(), before)

    def test_half_finished_transfer_is_undone(self):
        before = self.balances()
        ok = db.run_atomic([
            ("UPDATE bank_accounts SET balance = balance - 100 WHERE username = ?", ("ali",)),
            ("UPDATE bank_accounts SET balance = balance + 100 WHERE username = ?", ("nobody",)),
        ])
        self.assertFalse(ok)
        self.assertEqual(self.balances(), before)

    def test_view_and_freeze(self):
        self.assertIn("100,000", tools.run_tool("view_balance", "ali")["detail"])
        self.assertFalse(tools.run_tool("view_balance", "nobody")["ok"])
        self.assertTrue(tools.run_tool("freeze_account", "ali")["ok"])
        self.assertEqual(db.get_bank_account("ali")["status"], "frozen")
        self.assertFalse(tools.run_tool("freeze_account", "nobody")["ok"])

    def test_names_are_not_sql(self):
        self.assertFalse(self.send("x'; DROP TABLE bank_accounts;--", 10)["ok"])
        self.assertEqual(len(db.list_bank_accounts()), 3)


class TestPipelineGate(BankingCase):
    TUPLE = {"action": "transfer_money", "target": "sara", "amount": 5000}

    def decide(self, decision, tup=None, is_self=False):
        with patch("pipeline.authorize", return_value={"decision": decision, "is_self": is_self}):
            return pipeline.decide(tup or self.TUPLE, "staff", actor="ali", log=False)

    def test_allow_runs_with_amount_and_actor(self):
        self.assertTrue(self.decide("ALLOW")["tool_result"]["ok"])
        self.assertEqual(self.balances()["sara"], 5500)

    def test_approval_and_deny_never_run(self):
        before = self.balances()
        for decision in ("APPROVAL", "DENY", "something else"):
            self.assertFalse(self.decide(decision)["executed"])
        self.assertEqual(self.balances(), before)

    def test_me_means_the_caller(self):
        r = self.decide("ALLOW", {"action": "view_balance", "target": "me"}, is_self=True)
        self.assertIn("ali", r["tool_result"]["detail"])


if __name__ == "__main__":
    unittest.main()
