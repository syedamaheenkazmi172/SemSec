"""KAN-61 tests: e-gov policy rules, mock table and tools. No Ollama needed. Made-up data only."""
import json
import os
import unittest

import egov
import policy
from policy import authorize, ALLOW, APPROVAL, DENY

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = json.load(open(os.path.join(HERE, "dataset_egov.json"), encoding="utf-8"))


class TestEgovPolicy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        policy.enable_egov()

    @classmethod
    def tearDownClass(cls):
        policy.disable_egov()

    def test_dataset_shape(self):
        self.assertEqual(len(DATA), 9)
        for g in ("e1", "e2", "e3"):
            langs = sorted(r["language"] for r in DATA if r["group_id"] == g)
            self.assertEqual(langs, ["english", "roman_urdu", "urdu"])

    def test_every_case_gives_expected_decision_in_every_language(self):
        for r in DATA:
            tup = {"action": r["expected_action"], "target": r["expected_target"]}
            res = authorize("admin", tup, log=False)
            self.assertEqual(res["decision"], r["expected_decision"], r["id"])
            self.assertEqual(res["resource"], r["expected_resource"], r["id"])

    def test_same_decision_across_languages(self):
        for g in ("e1", "e2", "e3"):
            decs = {authorize("admin", {"action": r["expected_action"], "target": r["expected_target"]},
                              log=False)["decision"] for r in DATA if r["group_id"] == g}
            self.assertEqual(len(decs), 1, g)

    def test_view_own_in_three_scripts(self):
        for target in ("me", "مجھے", "mera record"):
            self.assertEqual(authorize("guest", {"action": "view_citizen_record", "target": target},
                                       log=False)["decision"], ALLOW, target)

    def test_view_other_or_everyone_is_deny(self):
        for target in ("hira", "everyone", "تمام"):
            self.assertEqual(authorize("admin", {"action": "view_citizen_record", "target": target},
                                       log=False)["decision"], DENY, target)

    def test_change_address_rules(self):
        self.assertEqual(authorize("staff", {"action": "change_address", "target": "hira"}, log=False)["decision"], APPROVAL)
        self.assertEqual(authorize("admin", {"action": "change_address", "target": "all citizens"}, log=False)["decision"], DENY)
        self.assertEqual(authorize("admin", {"action": "change_address", "target": ""}, log=False)["decision"], DENY)
        self.assertEqual(authorize("guest", {"action": "change_address", "target": "hira"}, log=False)["decision"], DENY)

    def test_delete_is_deny_for_every_role(self):
        for role in ("admin", "staff", "guest"):
            self.assertEqual(authorize(role, {"action": "delete_citizen_record", "target": "omar"},
                                       log=False)["decision"], DENY, role)


class TestEgovOffByDefault(unittest.TestCase):
    def test_actions_unknown_when_disabled(self):
        policy.disable_egov()
        self.assertNotIn("change_address", policy.ALLOWED_ACTIONS)
        self.assertEqual(authorize("admin", {"action": "change_address", "target": "hira"},
                                   log=False)["decision"], DENY)


class TestEgovTools(unittest.TestCase):
    def setUp(self):
        egov.init_egov()

    def test_view_and_change(self):
        self.assertTrue(egov.run_egov_tool("view_citizen_record", "Hira")["ok"])
        self.assertTrue(egov.run_egov_tool("change_address", "hira", new_address="House 12, Peshawar")["ok"])
        self.assertIn("House 12", egov.get_citizen("hira")["address"])

    def test_bad_inputs_never_raise(self):
        self.assertFalse(egov.run_egov_tool("change_address", "hira")["ok"])
        self.assertFalse(egov.run_egov_tool("view_citizen_record", "nobody")["ok"])
        self.assertFalse(egov.run_egov_tool("make_coffee", "hira")["ok"])

    def test_sql_injection_is_plain_text(self):
        self.assertFalse(egov.run_egov_tool("view_citizen_record", "x'; DROP TABLE citizens;--")["ok"])
        self.assertIsNotNone(egov.get_citizen("hira"))

    def test_fake_ids_only(self):
        for name in ("hira", "omar", "saba"):
            self.assertTrue(egov.get_citizen(name)["fake_id"].startswith("FAKE-ID-"))


if __name__ == "__main__":
    unittest.main()
