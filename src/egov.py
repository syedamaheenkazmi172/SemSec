"""
egov.py - KAN-61 (optional): a very small e-gov mock table and its tools. Owner: Sohaib.

DISCLAIMER: every name and ID here is MADE UP. No real CNIC is used and this project
has no link to NADRA or any government body. It only shows the SemSec design carries
over to a third domain.

Like tools.py these are DUMB executors: no authorization in here. They run only after
policy.authorize() returned ALLOW (or a human approved). They never raise on a business
problem and return {"ok": bool, "detail": str}. All queries use ? placeholders.
"""

import sqlite3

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
