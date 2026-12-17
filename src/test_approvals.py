"""
test_approvals.py - Unit tests for held requests (KAN-66). No Ollama needed.
"""

import os
import sys
import unittest
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__) or ".")
import approvals
import db
import pipeline
import policy

PROMOTE = {"action": "change_permission", "target": "zain", "resource": "permission",
           "permission_level": "admin"}


class TestApprovals(unittest.TestCase):
    def setUp(self):
        p = patch.object(policy, "LOG_PATH", None)
        p.start()
        self.addCleanup(p.stop)
        policy.clear_log()
        db.init_db()
        db.run("INSERT INTO accounts (username) VALUES ('zain')")

    def hold(self, tup=PROMOTE, role="admin", requester="me"):
        result = pipeline.decide(tup, role, actor=requester, log=False)
        self.assertEqual(result["decision"], "APPROVAL")
        self.assertTrue(approvals.submit({**result, "instruction": "Make Zain an admin."}, requester))
        return approvals.list_pending()[-1]["id"]

    def level(self):
        return db.get_account("zain")["permission_level"]

    def test_approve_runs_the_tool_once(self):
        rid = self.hold()
        self.assertEqual(self.level(), "viewer")
        with patch("pipeline.tools.run_tool", wraps=pipeline.tools.run_tool) as run:
            self.assertTrue(approvals.approve(rid, "boss", "admin")["ok"])
            self.assertFalse(approvals.approve(rid, "boss", "admin")["ok"])
            self.assertFalse(approvals.reject(rid, "boss", "admin")["ok"])
            self.assertEqual(run.call_count, 1)
        self.assertEqual(self.level(), "admin")
        saved = approvals.get_request(rid)
        self.assertEqual((saved["status"], saved["decided_by"]), ("approved", "boss"))
        self.assertEqual(policy.get_log()[-1]["status"], "approved")

    def test_reject_never_runs_the_tool(self):
        rid = self.hold()
        with patch("pipeline.tools.run_tool") as run:
            self.assertEqual(approvals.reject(rid, "boss", "admin")["status"], "rejected")
            self.assertFalse(approvals.approve(rid, "boss", "admin")["ok"])
            run.assert_not_called()
        self.assertEqual(self.level(), "viewer")
        self.assertEqual(policy.get_log()[-1]["status"], "rejected")

    def test_who_may_decide(self):
        rid = self.hold()
        for who, role in (("boss", "staff"), ("boss", "guest"), ("boss", None),
                          ("me", "admin"), (" ME ", "admin"), ("", "admin"), (None, "admin")):
            for act in (approvals.approve, approvals.reject):
                with self.subTest(who=who, role=role, act=act.__name__):
                    self.assertFalse(act(rid, who, role)["ok"])
                    self.assertEqual(approvals.get_request(rid)["status"], "pending")
        self.assertEqual(self.level(), "viewer")

    def test_allow_and_deny_are_never_saved(self):
        for tup in ({"action": "view_record", "target": "zain"}, {"action": "delete_account", "target": "everyone"},
                    {"action": "error"}):
            result = pipeline.decide(tup, "admin", execute=False, log=False)
            self.assertFalse(approvals.submit(result, "me"))
        self.assertEqual(approvals.list_pending(), [])

    def test_recheck_uses_the_original_role(self):
        rid = self.hold()
        for answer in ({"decision": "DENY"}, {"decision": "something else"}):
            rid = self.hold()
            with patch("approvals.authorize", return_value=answer) as check:
                self.assertEqual(approvals.approve(rid, "boss", "admin")["status"], "rejected")
                self.assertEqual(check.call_args.args[0], "admin")
        # the requester's role decides, not the approver's: staff may never change permissions
        db.run("UPDATE approvals SET role = 'staff' WHERE status = 'pending'")
        rid = approvals.list_pending()[0]["id"]
        self.assertEqual(approvals.approve(rid, "boss", "admin")["status"], "rejected")
        self.assertEqual(self.level(), "viewer")

    def test_many_clicks_at_once_run_the_tool_once(self):
        rid = self.hold()
        with patch("pipeline.tools.run_tool", return_value={"ok": True, "detail": "done"}) as run:
            with ThreadPoolExecutor(8) as pool:
                results = list(pool.map(lambda _: approvals.approve(rid, "boss", "admin"), range(24)))
            self.assertEqual(run.call_count, 1)
        self.assertEqual(sum(r["ok"] for r in results), 1)

    def test_approved_transfer_comes_from_the_requester(self):
        for name in ("me", "boss", "zain"):
            db.run("INSERT INTO bank_accounts (username, balance) VALUES (?, 100000)", (name,))
        tup = {"action": "transfer_money", "target": "zain", "amount": 75000}
        held = {"decision": "APPROVAL", "policy": {"role": "admin"}, "tuple": tup, "instruction": "x"}
        self.assertTrue(approvals.submit(held, "me"))
        with patch("approvals.authorize", return_value={"decision": "APPROVAL", "is_self": False}):
            self.assertTrue(approvals.approve(approvals.list_pending()[0]["id"], "boss", "admin")["ok"])
        self.assertEqual({a["username"]: a["balance"] for a in db.list_bank_accounts()},
                         {"me": 25000, "boss": 100000, "zain": 175000})

    def test_unknown_request(self):
        self.assertFalse(approvals.approve(999, "boss", "admin")["ok"])


if __name__ == "__main__":
    unittest.main()
