"""
approvals.py - Requests held for a human. (KAN-66)

When the policy says APPROVAL, submit() saves the request. An admin then calls
approve() or reject(). Rules:
  1. Only an admin can decide.
  2. Nobody can decide their own request.
  3. A request is decided only once.
  4. Only APPROVAL decisions are saved, so a DENY is never in the list.

approve() asks the policy again, using the requester's ORIGINAL role, in case
something changed. If the answer is now DENY the request is rejected instead.

There is no real login: the app passes in who the user is and their role.
"""

import json
import time

import db
from pipeline import execute_tool
from policy import ALLOW, APPROVAL, DENY, authorize, log_decision


def _name(x):
    return str(x or "").strip().lower()


def submit(result, requester):
    """Save a decide() / run_pipeline() result. Returns True if it was held."""
    if result.get("decision") != APPROVAL or not _name(requester):
        return False
    db.run("INSERT INTO approvals (requester, role, instruction, tuple) VALUES (?, ?, ?, ?)",
           (_name(requester), str(result["policy"].get("role")), str(result.get("instruction") or ""),
            json.dumps(result["tuple"], ensure_ascii=False)))
    return True


def list_pending():
    return db.run("SELECT * FROM approvals WHERE status = 'pending' ORDER BY id")


def get_request(request_id):
    rows = db.run("SELECT * FROM approvals WHERE id = ?", (request_id,))
    return rows[0] if rows else None


def blocked_reason(request, approver, approver_role):
    """Why this person may not decide this request, or None if they may."""
    if request is None:
        return "no such request"
    if request["status"] != "pending":
        return f"already {request['status']}"
    if _name(approver_role) != "admin":
        return "only an admin can decide"
    if not _name(approver) or _name(approver) == request["requester"]:
        return "you cannot decide your own request"
    return None


def _decide(request_id, approver, approver_role, approving):
    request = get_request(request_id)
    blocked = blocked_reason(request, approver, approver_role)
    if blocked:
        return {"ok": False, "status": request["status"] if request else None, "detail": blocked}

    status, policy = "rejected", {}
    if approving:
        tup = json.loads(request["tuple"])
        try:
            policy = authorize(request["role"], tup, actor=request["requester"], log=False)
        except Exception:
            policy = {"decision": DENY}
        if policy.get("decision") in (ALLOW, APPROVAL):     # anything else counts as DENY
            status = "approved"

    # Claim it BEFORE running the tool. Only one caller can move it out of
    # 'pending', so two quick clicks cannot run the tool twice.
    claimed = db.run_atomic([
        ("UPDATE approvals SET status = ?, decided_by = ?, decided_at = datetime('now', 'localtime') "
         "WHERE id = ? AND status = 'pending'", (status, _name(approver), request_id)),
    ])
    if not claimed:
        return {"ok": False, "status": None, "detail": "already decided"}

    if status == "approved":
        tool = execute_tool(tup, policy, request["requester"])
        ok, detail = tool["ok"], tool["detail"]
    elif approving:
        ok, detail = False, "the policy now denies this request, so it was rejected"
    else:
        ok, detail = True, "rejected, the tool was not run"

    db.run("UPDATE approvals SET outcome = ? WHERE id = ?", (detail, request_id))
    log_decision({"event": "approval", "request_id": request_id, "status": status,
                  "requester": request["requester"], "role": request["role"],
                  "decided_by": _name(approver), "instruction": request["instruction"],
                  "outcome": detail, "ts": time.strftime("%Y-%m-%d %H:%M:%S")})
    return {"ok": ok, "status": status, "detail": detail}


def approve(request_id, approver, approver_role):
    """{"ok", "status", "detail"}. Runs the tool once, as the requester."""
    return _decide(request_id, approver, approver_role, approving=True)


def reject(request_id, approver, approver_role):
    """{"ok", "status", "detail"}. Never runs the tool."""
    return _decide(request_id, approver, approver_role, approving=False)
