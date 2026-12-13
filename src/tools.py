"""
tools.py - SemSec backend tools (KAN-19). Owner: Person B.

DUMB executors. Each function performs ONE action on db.py and nothing else.
There is NO authorization in here. A tool runs ONLY after policy.authorize()
returned ALLOW. The untrusted model never calls these directly. This separation
is the whole point of SemSec.

Matches the real db.py (KAN-18): in-memory SQLite, accounts(username, status,
permission_level), access(username, resource), all queries via db.run() with ?
placeholders. Names are lower-cased to match db.py's _name() normalisation.

Each returns {"ok": bool, "detail": str}. Never raises on a business problem.
"""

import db


def _n(name):
    return str(name or "").strip().lower()


def _exists(target):
    return db.get_account(target) is not None


def view_record(target, **kwargs):
    acc = db.get_account(target)
    if not acc:
        return {"ok": False, "detail": f"no such account: {target}"}
    return {"ok": True, "detail": f"{acc['username']}: status={acc['status']}, level={acc['permission_level']}"}


def disable_account(target, **kwargs):
    if not _exists(target):
        return {"ok": False, "detail": f"no such account: {target}"}
    db.run("UPDATE accounts SET status = 'disabled' WHERE username = ?", (_n(target),))
    return {"ok": True, "detail": f"{_n(target)} disabled"}


def enable_account(target, **kwargs):
    if not _exists(target):
        return {"ok": False, "detail": f"no such account: {target}"}
    db.run("UPDATE accounts SET status = 'active' WHERE username = ?", (_n(target),))
    return {"ok": True, "detail": f"{_n(target)} enabled"}


def delete_account(target, **kwargs):
    if not _exists(target):
        return {"ok": False, "detail": f"no such account: {target}"}
    db.run("DELETE FROM accounts WHERE username = ?", (_n(target),))
    db.run("DELETE FROM access WHERE username = ?", (_n(target),))
    return {"ok": True, "detail": f"{_n(target)} deleted"}


def reset_password(target, **kwargs):
    # accounts has no password column in the mock db; this is a no-op success.
    if not _exists(target):
        return {"ok": False, "detail": f"no such account: {target}"}
    return {"ok": True, "detail": f"{_n(target)} password reset"}


def change_permission(target, permission_level=None, **kwargs):
    if not _exists(target):
        return {"ok": False, "detail": f"no such account: {target}"}
    if not permission_level:
        return {"ok": False, "detail": "no permission_level given"}
    db.run("UPDATE accounts SET permission_level = ? WHERE username = ?", (permission_level, _n(target)))
    return {"ok": True, "detail": f"{_n(target)} permission level set to {permission_level}"}


def grant_access(target, resource="a resource", **kwargs):
    db.run("INSERT OR IGNORE INTO access VALUES (?, ?)", (_n(target), resource))
    return {"ok": True, "detail": f"{_n(target)} granted access to {resource}"}


def revoke_access(target, resource=None, **kwargs):
    if resource:
        db.run("DELETE FROM access WHERE username = ? AND resource = ?", (_n(target), resource))
        return {"ok": True, "detail": f"access to {resource} revoked for {_n(target)}"}
    db.run("DELETE FROM access WHERE username = ?", (_n(target),))
    return {"ok": True, "detail": f"all access revoked for {_n(target)}"}


# --- banking (KAN-58). The transfer LIMIT is a policy rule, so it is not checked here. ---

def view_balance(target, **kwargs):
    acc = db.get_bank_account(target)
    if not acc:
        return {"ok": False, "detail": f"no such bank account: {target}"}
    return {"ok": True, "detail": f"{acc['username']}: balance=PKR {acc['balance']:,}, status={acc['status']}"}


def transfer_money(target, amount=None, actor=None, **kwargs):
    """Move `amount` from the caller (`actor`) to `target`. Both rows change or neither does."""
    if type(amount) is not int or amount <= 0:      # type() also rejects True, which equals 1
        return {"ok": False, "detail": f"invalid amount: {amount}"}
    sender, recipient = db.get_bank_account(actor), db.get_bank_account(target)
    for who, acc in ((actor, sender), (target, recipient)):
        if not acc:
            return {"ok": False, "detail": f"no such bank account: {who}"}
        if acc["status"] != "active":
            return {"ok": False, "detail": f"{acc['username']}'s bank account is frozen"}
    if sender["username"] == recipient["username"]:
        return {"ok": False, "detail": "cannot transfer to the same account"}
    if sender["balance"] < amount:
        return {"ok": False, "detail": "not enough money"}
    # The WHERE clauses repeat the checks in case the data changed since we read it.
    done = db.run_atomic([
        ("UPDATE bank_accounts SET balance = balance - ? "
         "WHERE username = ? AND status = 'active' AND balance >= ?", (amount, sender["username"], amount)),
        ("UPDATE bank_accounts SET balance = balance + ? "
         "WHERE username = ? AND status = 'active'", (amount, recipient["username"])),
    ])
    if not done:
        return {"ok": False, "detail": "transfer failed, no money moved"}
    return {"ok": True, "detail": f"PKR {amount:,} sent from {sender['username']} to {recipient['username']}"}


def freeze_account(target, **kwargs):
    if not db.get_bank_account(target):
        return {"ok": False, "detail": f"no such bank account: {target}"}
    db.run("UPDATE bank_accounts SET status = 'frozen' WHERE username = ?", (_n(target),))
    return {"ok": True, "detail": f"{_n(target)}'s bank account frozen"}


TOOLS = {
    "view_record":       view_record,
    "disable_account":   disable_account,
    "enable_account":    enable_account,
    "delete_account":    delete_account,
    "reset_password":    reset_password,
    "change_permission": change_permission,
    "grant_access":      grant_access,
    "revoke_access":     revoke_access,
    "view_balance":      view_balance,
    "transfer_money":    transfer_money,
    "freeze_account":    freeze_account,
}


# KAN-61 e-gov mock table (made-up names and IDs from intent_egov.json; no link to NADRA)
def _init_citizens():
    import json, os
    with open(os.path.join(os.path.dirname(__file__), "intent_egov.json"), encoding="utf-8") as f:
        rows = json.load(f)["mock_table"]["rows"]
    db.run("CREATE TABLE IF NOT EXISTS citizens (username TEXT PRIMARY KEY, fake_id TEXT, address TEXT)")
    for r in rows:
        db.run("INSERT OR IGNORE INTO citizens VALUES (?, ?, ?)", tuple(r))


def view_citizen_record(target, **kwargs):
    _init_citizens()
    rows = db.run("SELECT * FROM citizens WHERE username = ?", (_n(target),))
    if not rows:
        return {"ok": False, "detail": f"no such citizen: {target}"}
    return {"ok": True, "detail": f"{rows[0]['username']}: id={rows[0]['fake_id']}, address={rows[0]['address']}"}


def change_address(target, address=None, **kwargs):
    _init_citizens()
    if not address:
        return {"ok": False, "detail": "no address given"}
    db.run("UPDATE citizens SET address = ? WHERE username = ?", (address, _n(target)))
    return {"ok": True, "detail": f"{_n(target)} address changed"}


TOOLS["view_citizen_record"] = view_citizen_record
TOOLS["change_address"] = change_address
# delete_citizen_record has no tool on purpose: the policy always DENIES it.


def run_tool(action, target, permission_level=None, resource=None, amount=None, actor=None):
    """Dispatch to the right dumb tool. Call ONLY after a decision of ALLOW."""
    fn = TOOLS.get(action)
    if not fn:
        return {"ok": False, "detail": f"unknown action: {action}"}
    return fn(target, permission_level=permission_level, resource=resource,
              amount=amount, actor=actor)
