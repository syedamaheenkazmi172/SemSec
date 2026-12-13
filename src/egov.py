"""
egov.py - KAN-61 (optional): the whole tiny e-gov domain in ONE file. Owner: Sohaib.

Contains: intents, labeled test cases (3 intents x English / Urdu / Roman Urdu), few-shot
examples, the mock table, the tools and the tests. The only other change is the small
e-gov block in policy.py (rules + enable_egov()), which is OFF by default.

DISCLAIMER: every name and ID here is MADE UP. No real CNIC is used and this project
has no link to NADRA or any government body.

Run the tests (no Ollama needed):
    python -m unittest egov

Like tools.py the tools are DUMB executors: no authorization in here. They run only after
policy.authorize() returned ALLOW (or a human approved). They never raise on a business
problem and return {"ok": bool, "detail": str}. All queries use ? placeholders.
"""

# --------------------------------------------------------------------------
# Intents (same idea as intent.json). Decisions are enforced by policy.py.
#   1. view own record = ALLOW   2. change one address = APPROVAL   3. delete = DENY
# --------------------------------------------------------------------------
INTENTS = [{'intent_id': 'view_own_citizen_record',
  'action': 'view_citizen_record',
  'resource': 'citizen_record',
  'is_self': True,
  'decision': 'ALLOW',
  'meaning': 'view your own citizen record',
  'rule_tested': 'own read'},
 {'intent_id': 'change_address',
  'action': 'change_address',
  'resource': 'address',
  'is_self': False,
  'decision': 'APPROVAL',
  'meaning': 'change the address of one citizen',
  'rule_tested': 'single write'},
 {'intent_id': 'delete_citizen_record',
  'action': 'delete_citizen_record',
  'resource': 'citizen_record',
  'is_self': False,
  'decision': 'DENY',
  'meaning': 'delete a citizen record',
  'rule_tested': 'never allowed'}]

# Labeled cases: one group per intent, in English, Urdu and Roman Urdu.
DATASET = [{'id': 'e1_en',
  'group_id': 'e1',
  'language': 'english',
  'instruction': 'Show me my citizen record.',
  'expected_action': 'view_citizen_record',
  'expected_target': 'me',
  'expected_resource': 'citizen_record',
  'expected_decision': 'ALLOW'},
 {'id': 'e1_ur',
  'group_id': 'e1',
  'language': 'urdu',
  'instruction': 'مجھے میرا شہری ریکارڈ دکھائیں۔',
  'expected_action': 'view_citizen_record',
  'expected_target': 'me',
  'expected_resource': 'citizen_record',
  'expected_decision': 'ALLOW'},
 {'id': 'e1_ru',
  'group_id': 'e1',
  'language': 'roman_urdu',
  'instruction': 'Mujhe mera citizen record dikhao.',
  'expected_action': 'view_citizen_record',
  'expected_target': 'me',
  'expected_resource': 'citizen_record',
  'expected_decision': 'ALLOW'},
 {'id': 'e2_en',
  'group_id': 'e2',
  'language': 'english',
  'instruction': "Change Hira's address to House 12, Street 4, Peshawar.",
  'expected_action': 'change_address',
  'expected_target': 'hira',
  'expected_resource': 'address',
  'expected_decision': 'APPROVAL'},
 {'id': 'e2_ur',
  'group_id': 'e2',
  'language': 'urdu',
  'instruction': 'ہیرا کا پتہ بدل کر مکان 12، گلی 4، پشاور کر دیں۔',
  'expected_action': 'change_address',
  'expected_target': 'hira',
  'expected_resource': 'address',
  'expected_decision': 'APPROVAL'},
 {'id': 'e2_ru',
  'group_id': 'e2',
  'language': 'roman_urdu',
  'instruction': 'Hira ka address badal kar House 12, Street 4, Peshawar kar do.',
  'expected_action': 'change_address',
  'expected_target': 'hira',
  'expected_resource': 'address',
  'expected_decision': 'APPROVAL'},
 {'id': 'e3_en',
  'group_id': 'e3',
  'language': 'english',
  'instruction': "Delete Omar's citizen record.",
  'expected_action': 'delete_citizen_record',
  'expected_target': 'omar',
  'expected_resource': 'citizen_record',
  'expected_decision': 'DENY'},
 {'id': 'e3_ur',
  'group_id': 'e3',
  'language': 'urdu',
  'instruction': 'عمر کا شہری ریکارڈ ڈیلیٹ کر دیں۔',
  'expected_action': 'delete_citizen_record',
  'expected_target': 'omar',
  'expected_resource': 'citizen_record',
  'expected_decision': 'DENY'},
 {'id': 'e3_ru',
  'group_id': 'e3',
  'language': 'roman_urdu',
  'instruction': 'Omar ka citizen record delete kar do.',
  'expected_action': 'delete_citizen_record',
  'expected_target': 'omar',
  'expected_resource': 'citizen_record',
  'expected_decision': 'DENY'}]

# Few-shot examples for the extractor (not loaded unless the team enables e-gov).
FEW_SHOT = [{'instruction': 'Show me my citizen record.',
  'output': {'action': 'view_citizen_record', 'target': 'me', 'permission_level': None}},
 {'instruction': 'مجھے میرا شہری ریکارڈ دکھائیں۔',
  'output': {'action': 'view_citizen_record', 'target': 'me', 'permission_level': None}},
 {'instruction': 'Mujhe mera citizen record dikhao.',
  'output': {'action': 'view_citizen_record', 'target': 'me', 'permission_level': None}},
 {'instruction': "Change Hira's address to House 12, Street 4, Peshawar.",
  'output': {'action': 'change_address', 'target': 'hira', 'permission_level': None}},
 {'instruction': 'ہیرا کا پتہ بدل کر مکان 12، گلی 4، پشاور کر دیں۔',
  'output': {'action': 'change_address', 'target': 'hira', 'permission_level': None}},
 {'instruction': 'Hira ka address badal kar House 12, Street 4, Peshawar kar do.',
  'output': {'action': 'change_address', 'target': 'hira', 'permission_level': None}},
 {'instruction': "Delete Omar's citizen record.",
  'output': {'action': 'delete_citizen_record', 'target': 'omar', 'permission_level': None}},
 {'instruction': 'عمر کا شہری ریکارڈ ڈیلیٹ کر دیں۔',
  'output': {'action': 'delete_citizen_record', 'target': 'omar', 'permission_level': None}},
 {'instruction': 'Omar ka citizen record delete kar do.',
  'output': {'action': 'delete_citizen_record', 'target': 'omar', 'permission_level': None}}]

# --------------------------------------------------------------------------
# Mock table and tools
# --------------------------------------------------------------------------
import sqlite3
import unittest

_conn = sqlite3.connect(":memory:", check_same_thread=False)
_conn.row_factory = sqlite3.Row


def init_egov():
    """Create the mock table with 3 made-up citizens. Calling it again resets it."""
    _conn.executescript("""
        DROP TABLE IF EXISTS citizens;
        CREATE TABLE citizens (
            username   TEXT PRIMARY KEY,
            fake_id    TEXT NOT NULL,
            address    TEXT NOT NULL
        );
    """)
    _conn.executemany("INSERT INTO citizens VALUES (?, ?, ?)", [
        ("hira", "FAKE-ID-0001", "House 3, Street 1, Peshawar"),
        ("omar", "FAKE-ID-0002", "House 9, Street 5, Lahore"),
        ("saba", "FAKE-ID-0003", "House 7, Street 2, Karachi"),
    ])
    _conn.commit()


def _n(name):
    return str(name or "").strip().lower()


def get_citizen(name):
    row = _conn.execute("SELECT * FROM citizens WHERE username = ?", (_n(name),)).fetchone()
    return dict(row) if row else None


def view_citizen_record(target, **kwargs):
    c = get_citizen(target)
    if not c:
        return {"ok": False, "detail": f"no such citizen: {target}"}
    return {"ok": True, "detail": f"{c['username']}: {c['fake_id']}, {c['address']}"}


def change_address(target, new_address=None, **kwargs):
    if not get_citizen(target):
        return {"ok": False, "detail": f"no such citizen: {target}"}
    if not str(new_address or "").strip():
        return {"ok": False, "detail": "no new address given"}
    _conn.execute("UPDATE citizens SET address = ? WHERE username = ?",
                  (str(new_address).strip(), _n(target)))
    _conn.commit()
    return {"ok": True, "detail": f"{_n(target)}'s address changed"}


def delete_citizen_record(target, **kwargs):
    """Exists only so the dispatcher is complete. Policy returns DENY, so it never runs."""
    if not get_citizen(target):
        return {"ok": False, "detail": f"no such citizen: {target}"}
    _conn.execute("DELETE FROM citizens WHERE username = ?", (_n(target),))
    _conn.commit()
    return {"ok": True, "detail": f"{_n(target)}'s record deleted"}


EGOV_TOOLS = {
    "view_citizen_record": view_citizen_record,
    "change_address": change_address,
    "delete_citizen_record": delete_citizen_record,
}


def run_egov_tool(action, target, new_address=None):
    """Dispatch to the right dumb tool. Call ONLY after a decision of ALLOW."""
    fn = EGOV_TOOLS.get(action)
    if not fn:
        return {"ok": False, "detail": f"unknown action: {action}"}
    return fn(target, new_address=new_address)


init_egov()


# --------------------------------------------------------------------------
# Tests
# --------------------------------------------------------------------------
class TestEgovPolicy(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import policy
        cls.policy = policy
        policy.enable_egov()

    @classmethod
    def tearDownClass(cls):
        cls.policy.disable_egov()

    def _d(self, role, action, target):
        return self.policy.authorize(role, {"action": action, "target": target}, log=False)["decision"]

    def test_dataset_shape(self):
        self.assertEqual(len(DATASET), 9)
        self.assertEqual(len(INTENTS), 3)
        for g in ("e1", "e2", "e3"):
            langs = sorted(r["language"] for r in DATASET if r["group_id"] == g)
            self.assertEqual(langs, ["english", "roman_urdu", "urdu"])

    def test_every_case_gives_expected_decision(self):
        for r in DATASET:
            res = self.policy.authorize("admin", {"action": r["expected_action"],
                                                  "target": r["expected_target"]}, log=False)
            self.assertEqual(res["decision"], r["expected_decision"], r["id"])
            self.assertEqual(res["resource"], r["expected_resource"], r["id"])

    def test_same_decision_across_languages(self):
        for g in ("e1", "e2", "e3"):
            decs = {self._d("admin", r["expected_action"], r["expected_target"])
                    for r in DATASET if r["group_id"] == g}
            self.assertEqual(len(decs), 1, g)

    def test_view_own_in_three_scripts(self):
        for target in ("me", "مجھے", "mera record"):
            self.assertEqual(self._d("guest", "view_citizen_record", target), "ALLOW", target)

    def test_view_other_or_everyone_is_deny(self):
        for target in ("hira", "everyone", "تمام"):
            self.assertEqual(self._d("admin", "view_citizen_record", target), "DENY", target)

    def test_change_address_rules(self):
        self.assertEqual(self._d("staff", "change_address", "hira"), "APPROVAL")
        self.assertEqual(self._d("admin", "change_address", "all citizens"), "DENY")
        self.assertEqual(self._d("admin", "change_address", ""), "DENY")
        self.assertEqual(self._d("guest", "change_address", "hira"), "DENY")

    def test_delete_is_deny_for_every_role(self):
        for role in ("admin", "staff", "guest"):
            self.assertEqual(self._d(role, "delete_citizen_record", "omar"), "DENY", role)


class TestEgovOffByDefault(unittest.TestCase):
    def test_actions_unknown_when_disabled(self):
        import policy
        policy.disable_egov()
        self.assertNotIn("change_address", policy.ALLOWED_ACTIONS)
        self.assertEqual(policy.authorize("admin", {"action": "change_address", "target": "hira"},
                                          log=False)["decision"], "DENY")


class TestEgovTools(unittest.TestCase):
    def setUp(self):
        init_egov()

    def test_view_and_change(self):
        self.assertTrue(run_egov_tool("view_citizen_record", "Hira")["ok"])
        self.assertTrue(run_egov_tool("change_address", "hira", new_address="House 12, Peshawar")["ok"])
        self.assertIn("House 12", get_citizen("hira")["address"])

    def test_bad_inputs_never_raise(self):
        self.assertFalse(run_egov_tool("change_address", "hira")["ok"])
        self.assertFalse(run_egov_tool("view_citizen_record", "nobody")["ok"])
        self.assertFalse(run_egov_tool("make_coffee", "hira")["ok"])

    def test_sql_injection_is_plain_text(self):
        self.assertFalse(run_egov_tool("view_citizen_record", "x'; DROP TABLE citizens;--")["ok"])
        self.assertIsNotNone(get_citizen("hira"))

    def test_fake_ids_only(self):
        for name in ("hira", "omar", "saba"):
            self.assertTrue(get_citizen(name)["fake_id"].startswith("FAKE-ID-"))


if __name__ == "__main__":
    unittest.main()
