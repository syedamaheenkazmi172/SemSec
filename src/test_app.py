"""
test_app.py - Dashboard tests (KAN-60, KAN-66). Needs streamlit, but not Ollama:
the two model calls are replaced with fixed answers.
"""

import os
import sys
import unittest
from unittest.mock import patch

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import streamlit as st
from streamlit.testing.v1 import AppTest

import agent
import db
import policy

VIEW = {"action": "view_record", "target": "zain", "resource": "record", "permission_level": None,
        "requires_approval": False, "is_bulk": False, "sensitive": False}


class AppCase(unittest.TestCase):
    def setUp(self):
        st.cache_resource.clear()
        self.tuple = dict(VIEW)
        for p in (patch("extractor.extract", side_effect=lambda text: dict(self.tuple)),
                  patch("agent.propose", side_effect=lambda text, domain="accounts": dict(VIEW)),
                  patch.object(policy, "LOG_PATH", None)):
            p.start()
            self.addCleanup(p.stop)
        self.at = AppTest.from_file(os.path.join(HERE, "app.py"), default_timeout=30).run()
        self.ok()

    def ok(self):
        self.assertEqual([e.value for e in self.at.exception], [])

    def box(self, label):
        return next(b for b in self.at.selectbox if b.label == label)

    def click(self, label=None, key=None):
        b = self.at.button(key=key) if key else next(b for b in self.at.button if b.label == label)
        b.click().run()
        self.ok()

    def text(self):
        return " ".join(m.value for m in self.at.markdown)


class TestDomains(AppCase):
    def test_every_example_in_both_tabs_and_domains(self):
        for domain in ("accounts", "banking", "accounts"):
            self.box("Domain").set_value(domain).run()
            self.ok()
            names = [b.key[len("single_"):] for b in self.at.button if (b.key or "").startswith("single_")]
            self.assertEqual(len(names), 4)
            for name in names:
                with self.subTest(domain=domain, example=name):
                    self.click(key=f"single_{name}")
                    self.click("Check")
                    self.assertIn("Tool ran", self.text())
                    self.click(key=f"cmp_{name}")
                    self.click("Compare")
                    self.assertIn("SemSec is equivalent", self.text())

    def test_compare_never_runs_a_tool(self):
        self.tuple.update(action="disable_account", target="zain", resource="account")
        self.click("Compare")
        self.assertEqual(db.get_account("zain")["status"], "active")
        self.click(key="single_Delete an account")
        self.click("Check")
        self.assertEqual(db.get_account("zain")["status"], "disabled")


class TestApprovalsTab(AppCase):
    def hold(self):
        self.tuple.update(action="change_permission", resource="permission", permission_level="admin")
        self.click(key="single_Promote to admin")
        self.click("Check")
        self.assertIn("Held for human approval", self.text())

    def test_own_request_blocked_then_boss_approves(self):
        self.hold()
        self.assertTrue(self.at.button(key="approve_1").disabled)
        self.box("Acting as").set_value("boss").run()
        self.box("Acting role").set_value("staff").run()
        self.assertTrue(self.at.button(key="approve_1").disabled)
        self.box("Acting role").set_value("admin").run()
        self.click(key="approve_1")
        self.assertEqual(db.get_account("zain")["permission_level"], "admin")
        self.assertIn("No pending requests.", [i.value for i in self.at.info])

    def test_reject_and_second_window(self):
        self.hold()
        self.at = AppTest.from_file(os.path.join(HERE, "app.py"), default_timeout=30).run()
        self.ok()                                       # a new window must not wipe the request
        self.box("Acting as").set_value("boss").run()
        self.click(key="reject_1")
        self.assertEqual(db.get_account("zain")["permission_level"], "viewer")
        self.assertIn("No pending requests.", [i.value for i in self.at.info])

    def test_reset_demo_data(self):
        self.hold()
        self.click("Reset demo data")
        self.assertIn("No pending requests.", [i.value for i in self.at.info])


class TestAgentDomains(unittest.TestCase):
    OUT = {"action": "transfer_money", "target": "zain", "permission_level": None, "amount": 5000}

    def test_banking_actions_only_in_banking_domain(self):
        with patch("agent.call_model", return_value=(self.OUT, 0)):
            self.assertEqual(agent.propose("x")["action"], "invalid")
            r = agent.propose("x", "banking")
        self.assertEqual((r["action"], r["resource"], r["amount"]), ("transfer_money", "funds", 5000))


if __name__ == "__main__":
    unittest.main()
