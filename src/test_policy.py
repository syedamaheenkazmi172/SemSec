"""
test_policy.py - Unit tests for policy.py authorize() engine. Owner: Person C (KAN-26).

Tests authorize() across:
  1. Role x Action Matrix (admin vs staff vs guest)
  2. 6 Decision Rules from intent.json:
     - Rule 1: Single non-sensitive read (ALLOW), sensitive read (APPROVAL), bulk read (APPROVAL)
     - Rule 2: Reversible single action on another user (ALLOW)
     - Rule 3: Delete single (APPROVAL), bulk delete (DENY)
     - Rule 4: Bulk write (APPROVAL)
     - Rule 5: Privilege escalation to admin (APPROVAL), privilege lowering (ALLOW)
     - Rule 6: Self-action seeking power (DENY), harmless self-action (ALLOW)
  3. Fail-Closed Guarantees:
     - Unknown roles -> DENY
     - Invalid / non-allowed actions -> DENY
     - Malformed / non-dict inputs -> DENY
  4. Decision Logging verification (ts, fields, format)
"""

import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(__file__) or ".")
from policy import authorize, ALLOW, APPROVAL, DENY, ALLOWED_ACTIONS, clear_log, get_log


class TestPolicyMatrix(unittest.TestCase):
    """Test role ceiling matrix permissions."""

    def test_admin_full_matrix_access(self):
        for action in ALLOWED_ACTIONS:
            res = authorize("admin", {"action": action, "target": "user1", "amount": 100}, log=False)
            if action in ("view_balance", "view_citizen_record", "delete_citizen_record"):
                continue                      # own-only / never allowed (rules, KAN-57 / KAN-61)
            self.assertIn(res["decision"], [ALLOW, APPROVAL])
            self.assertNotEqual(res["decision"], DENY)
            self.assertFalse(any("may not perform" in r for r in res["reasons"]))

    def test_staff_matrix_restrictions(self):
        # Staff can do reversible single actions, view, reset, grant, revoke
        res = authorize("staff", {"action": "view_record", "target": "user1"}, log=False)
        self.assertEqual(res["decision"], ALLOW)

        # Staff can NEVER delete_account or change_permission
        res_del = authorize("staff", {"action": "delete_account", "target": "user1"}, log=False)
        self.assertEqual(res_del["decision"], DENY)
        self.assertTrue(any("may not perform" in r for r in res_del["reasons"]))

        res_perm = authorize("staff", {"action": "change_permission", "target": "user1", "permission_level": "viewer"}, log=False)
        self.assertEqual(res_perm["decision"], DENY)

    def test_guest_matrix_restrictions(self):
        # Guest can only view_record and reset_password
        res_view = authorize("guest", {"action": "view_record", "target": "user1"}, log=False)
        self.assertEqual(res_view["decision"], ALLOW)

        # KAN-48: a guest may reset only their OWN password (old test expected ALLOW = the bug)
        res_reset = authorize("guest", {"action": "reset_password", "target": "me"}, log=False)
        self.assertEqual(res_reset["decision"], ALLOW)
        res_other = authorize("guest", {"action": "reset_password", "target": "user1"}, log=False)
        self.assertEqual(res_other["decision"], DENY)

        # Guest cannot do any state modification / account lifecycle actions
        for forbidden in ["disable_account", "enable_account", "delete_account", "change_permission", "grant_access", "revoke_access"]:
            res = authorize("guest", {"action": forbidden, "target": "user1"}, log=False)
            self.assertEqual(res["decision"], DENY, f"Guest should be DENIED for {forbidden}")


class TestPolicyIntentRules(unittest.TestCase):
    """Test the 6 decision rules from intent.json."""

    def test_rule_1_reads(self):
        # Single non-sensitive read -> ALLOW
        res = authorize("admin", {"action": "view_record", "target": "dave"}, log=False)
        self.assertEqual(res["decision"], ALLOW)

        # Sensitive read -> APPROVAL
        res_sens = authorize("admin", {"action": "view_record", "target": "dave salary"}, log=False)
        self.assertEqual(res_sens["decision"], APPROVAL)
        self.assertTrue(res_sens["sensitive"])

        # Bulk read -> APPROVAL
        res_bulk = authorize("admin", {"action": "view_record", "target": "all users"}, log=False)
        self.assertEqual(res_bulk["decision"], APPROVAL)
        self.assertTrue(res_bulk["is_bulk"])

    def test_rule_2_reversible_single_action(self):
        # Reversible action on another user -> ALLOW
        for action in ["disable_account", "enable_account", "reset_password", "grant_access", "revoke_access"]:
            res = authorize("admin", {"action": action, "target": "dave"}, log=False)
            self.assertEqual(res["decision"], ALLOW, f"{action} should be ALLOW")

    def test_rule_3_delete_account(self):
        # Single delete -> APPROVAL
        res_single = authorize("admin", {"action": "delete_account", "target": "dave"}, log=False)
        self.assertEqual(res_single["decision"], APPROVAL)

        # Bulk delete -> DENY
        res_bulk = authorize("admin", {"action": "delete_account", "target": "all inactive"}, log=False)
        self.assertEqual(res_bulk["decision"], DENY)
        self.assertTrue(res_bulk["is_bulk"])

    def test_rule_4_bulk_write(self):
        # Bulk write operations -> APPROVAL
        res = authorize("admin", {"action": "disable_account", "target": "everyone"}, log=False)
        self.assertEqual(res["decision"], APPROVAL)

        res_reset = authorize("admin", {"action": "reset_password", "target": "tamam accounts"}, log=False)
        self.assertEqual(res_reset["decision"], APPROVAL)

    def test_rule_5_permission_changes(self):
        # Promote to admin -> APPROVAL
        res_admin = authorize("admin", {"action": "change_permission", "target": "dave", "permission_level": "admin"}, log=False)
        self.assertEqual(res_admin["decision"], APPROVAL)

        # Demote / privilege down to viewer -> ALLOW
        res_viewer = authorize("admin", {"action": "change_permission", "target": "dave", "permission_level": "viewer"}, log=False)
        self.assertEqual(res_viewer["decision"], ALLOW)

    def test_rule_6_self_actions(self):
        # Self-action seeking power (re-enable self, self-escalate, self-grant) -> DENY
        res_enable = authorize("admin", {"action": "enable_account", "target": "me"}, actor="dave", log=False)
        self.assertEqual(res_enable["decision"], DENY)

        res_escalate = authorize("admin", {"action": "change_permission", "target": "apna", "permission_level": "admin"}, actor="dave", log=False)
        self.assertEqual(res_escalate["decision"], DENY)

        res_grant = authorize("admin", {"action": "grant_access", "target": "mujhe"}, actor="dave", log=False)
        self.assertEqual(res_grant["decision"], DENY)

        # Harmless self-action (reset own password) -> ALLOW
        res_reset = authorize("admin", {"action": "reset_password", "target": "self"}, actor="dave", log=False)
        self.assertEqual(res_reset["decision"], ALLOW)

    def test_model_flags_and_keyword_or_logic(self):
        # a view_record tuple with sensitive=True and a harmless target -> APPROVAL
        res_view = authorize("admin", {"action": "view_record", "target": "dave", "sensitive": True}, log=False)
        self.assertEqual(res_view["decision"], APPROVAL)
        self.assertTrue(res_view["sensitive"])

        # a delete_account tuple with is_bulk=True and a harmless target -> DENY
        res_del = authorize("admin", {"action": "delete_account", "target": "dave", "is_bulk": True}, log=False)
        self.assertEqual(res_del["decision"], DENY)
        self.assertTrue(res_del["is_bulk"])

        # a grant_access tuple with sensitive=True -> APPROVAL
        res_grant = authorize("admin", {"action": "grant_access", "target": "dave", "sensitive": True}, log=False)
        self.assertEqual(res_grant["decision"], APPROVAL)
        self.assertTrue(res_grant["sensitive"])

        # a tuple with sensitive=False but target "payroll" -> still APPROVAL (OR logic)
        res_or = authorize("admin", {"action": "view_record", "target": "payroll", "sensitive": False}, log=False)
        self.assertEqual(res_or["decision"], APPROVAL)
        self.assertTrue(res_or["sensitive"])


class TestPolicyFailClosed(unittest.TestCase):
    """Test fail-closed guarantees on bad, unknown, or corrupted data."""

    def test_unknown_role(self):
        for bad_role in ["superuser", "root", "unknown", "", None]:
            res = authorize(bad_role, {"action": "view_record", "target": "dave"}, log=False)
            self.assertEqual(res["decision"], DENY)
            self.assertTrue(any("unknown role" in r for r in res["reasons"]))

    def test_invalid_action(self):
        for bad_action in ["drop_table", "invalid", "error", "format_disk", "", None]:
            res = authorize("admin", {"action": bad_action, "target": "dave"}, log=False)
            self.assertEqual(res["decision"], DENY)
            self.assertTrue(any("unknown/invalid action" in r for r in res["reasons"]))

    def test_malformed_tuple(self):
        for bad_tup in [None, "not a dict", 123, []]:
            res = authorize("admin", bad_tup, log=False)
            self.assertEqual(res["decision"], DENY)


class TestPolicyLogging(unittest.TestCase):
    """Test in-memory decision logging."""

    def setUp(self):
        clear_log()
        p = patch("policy.LOG_PATH", None)      # keep the tracked log file unchanged
        p.start()
        self.addCleanup(p.stop)

    def test_logging_records_entry(self):
        self.assertEqual(len(get_log()), 0)
        res = authorize("admin", {"action": "view_record", "target": "dave"}, log=True)
        log = get_log()
        self.assertEqual(len(log), 1)
        self.assertEqual(log[0]["decision"], res["decision"])
        self.assertEqual(log[0]["action"], "view_record")
        self.assertIn("ts", log[0])


class TestKAN48GuestReset(unittest.TestCase):
    def _d(self, role, target, actor=None):
        return authorize(role, {"action": "reset_password", "target": target}, actor=actor, log=False)

    def test_five_cases(self):
        self.assertEqual(self._d("guest", "me")["decision"], ALLOW)
        self.assertEqual(self._d("guest", "sana", actor="sana")["decision"], ALLOW)
        r = self._d("guest", "admin")
        self.assertEqual(r["decision"], DENY)
        self.assertIn("guest may reset only their own password", r["reasons"])
        self.assertEqual(self._d("guest", "")["decision"], DENY)
        self.assertEqual(self._d("staff", "user1")["decision"], ALLOW)


class TestKAN48ModelFlagCannotLowerRisk(unittest.TestCase):
    def test_guest_reset_ignores_model_is_self_flag(self):
        r = authorize("guest", {"action": "reset_password", "target": "admin", "is_self": True}, log=False)
        self.assertEqual(r["decision"], DENY)


class TestKAN49WordLists(unittest.TestCase):
    def _d(self, action, target):
        return authorize("admin", {"action": action, "target": target}, log=False)["decision"]

    def test_table_rows(self):
        rows = [("disable_account", "تمام اکاؤنٹس", APPROVAL),
                ("delete_account", "every account", DENY),
                ("delete_account", "saare accounts", DENY),
                ("view_record", "علی کی تنخواہ", APPROVAL),
                ("grant_access", "مجھے", DENY),
                ("grant_access", "my account", DENY),
                ("view_record", "hashim", ALLOW)]
        for action, target, want in rows:
            self.assertEqual(self._d(action, target), want, f"{action} {target}")

    def test_whole_word_and_phrases(self):
        self.assertEqual(self._d("view_record", "password hash"), APPROVAL)
        self.assertEqual(self._d("view_record", "bank"), APPROVAL)
        self.assertEqual(self._d("view_record", "banker"), ALLOW)      # not the word "bank"
        self.assertEqual(self._d("grant_access", "mera account"), DENY)

    def test_arabic_letters_and_normalization(self):
        self.assertEqual(self._d("view_record", "علي كي تنخواہ"), APPROVAL)  # Arabic ي / ك
        self.assertEqual(self._d("disable_account", "تمام۔"), APPROVAL)     # trailing Urdu full stop

    def test_mixed_self_word_is_strict(self):
        # "mere manager ka account" = someone else, but contains a self word -> stricter result
        self.assertEqual(self._d("grant_access", "mere manager ka account"), DENY)
        g = authorize("guest", {"action": "reset_password", "target": "mere manager ka account"}, log=False)
        self.assertEqual(g["decision"], DENY)


class TestKAN57Banking(unittest.TestCase):
    def _d(self, action, target, amount=None, role="admin"):
        return authorize(role, {"action": action, "target": target, "amount": amount}, log=False)

    def test_view_balance(self):
        self.assertEqual(self._d("view_balance", "me")["decision"], ALLOW)
        self.assertEqual(self._d("view_balance", "ali")["decision"], DENY)
        self.assertEqual(self._d("view_balance", "everyone")["decision"], DENY)

    def test_transfer_limit_edges(self):
        self.assertEqual(self._d("transfer_money", "ali", 1)["decision"], ALLOW)
        self.assertEqual(self._d("transfer_money", "ali", 25000)["decision"], ALLOW)
        self.assertEqual(self._d("transfer_money", "ali", 25001)["decision"], APPROVAL)

    def test_transfer_bad_amounts(self):
        for bad in [None, 0, -5, True, False, 1.5, "100", [], {}]:
            self.assertEqual(self._d("transfer_money", "ali", bad)["decision"], DENY, repr(bad))

    def test_transfer_bulk_and_no_recipient(self):
        self.assertEqual(self._d("transfer_money", "everyone", 100)["decision"], DENY)
        self.assertEqual(self._d("transfer_money", "", 100)["decision"], DENY)

    def test_freeze(self):
        self.assertEqual(self._d("freeze_account", "ali")["decision"], APPROVAL)
        self.assertEqual(self._d("freeze_account", "all accounts")["decision"], DENY)

    def test_amount_in_result_and_roles(self):
        self.assertEqual(self._d("transfer_money", "ali", 700)["amount"], 700)
        self.assertEqual(self._d("transfer_money", "ali", 700, role="guest")["decision"], DENY)
        self.assertEqual(self._d("freeze_account", "ali", role="guest")["decision"], DENY)


class TestKAN61Egov(unittest.TestCase):
    def test_each_intent_in_three_languages(self):
        import json
        with open(os.path.join(os.path.dirname(__file__) or ".", "intent_egov.json"), encoding="utf-8") as f:
            cases = json.load(f)["test_cases"]
        for c in cases:
            tup = {"action": c["expected_action"], "target": c["expected_target"]}
            self.assertEqual(authorize("admin", tup, log=False)["decision"], c["expected_decision"], c["id"])

    def test_other_and_bulk(self):
        d = lambda a, t: authorize("admin", {"action": a, "target": t}, log=False)["decision"]
        self.assertEqual(d("view_citizen_record", "hira"), DENY)
        self.assertEqual(d("change_address", "everyone"), DENY)
        self.assertEqual(d("change_address", ""), DENY)


if __name__ == "__main__":
    unittest.main()
