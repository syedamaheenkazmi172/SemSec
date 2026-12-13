"""
policy.py - SemSec reference monitor (deterministic policy engine). Owner: Person C.  (KAN-25)

Takes the canonical tuple from extract() plus the caller's role and returns a
decision: ALLOW / APPROVAL / DENY. No LLM in here - same input, same output.

    authorize(role, tup, actor=None) -> dict
        {"decision", "reasons", "role", "action", "target", "resource",
         "permission_level", "amount", "is_self", "is_bulk", "sensitive", "ts"}

Decision = the MOST RESTRICTIVE of:
    1. role x action matrix   (can this role ever do this action?)
    2. intent rules           (the 6 decision_rules in intent.json)
    3. extractor's requires_approval flag (only if HONOR_EXTRACTOR_APPROVAL;
       can only raise ALLOW -> APPROVAL, never lower a decision)
Fail closed: unknown role, unknown/invalid/error action -> DENY.

Every call is written to the decision log (in memory + decision_log.jsonl).

Names follow bakeoff.py (ALLOWED_ACTIONS, RESOURCE_FOR_ACTION, RISKY_ACTIONS).
"""

import json
import os
import re
import time
import unicodedata

ALLOWED_ACTIONS = [
    "view_record", "disable_account", "enable_account", "delete_account",
    "reset_password", "change_permission", "grant_access", "revoke_access",
    # KAN-57 banking (names are the KAN-56 proposal; update if the team renames them)
    "view_balance", "transfer_money", "freeze_account",
]

RESOURCE_FOR_ACTION = {
    "view_record": "record",
    "disable_account": "account",
    "enable_account": "account",
    "delete_account": "account",
    "reset_password": "password",
    "change_permission": "permission",
    "grant_access": "access",
    "revoke_access": "access",
    "view_balance": "balance",
    "transfer_money": "funds",
    "freeze_account": "bank_account",
}

RISKY_ACTIONS = {"delete_account", "disable_account", "change_permission",
                 "grant_access", "revoke_access", "reset_password",
                 "transfer_money", "freeze_account"}

# KAN-57: a transfer above this amount needs a human to approve it.
# Known gap: several small transfers can add up to more than the limit.
# A daily total per account would fix it (out of scope; mention in the viva).
TRANSFER_LIMIT = 50000

# KAN-61 (optional): tiny e-gov domain. Made-up data only; no link to NADRA.
# OFF by default so the extractor prompt and the final evaluation do not change.
# Turn on with enable_egov() or the environment variable SEMSEC_EGOV=1.
EGOV_ACTIONS = ["view_citizen_record", "change_address", "delete_citizen_record"]
EGOV_RESOURCES = {"view_citizen_record": "citizen_record",
                  "change_address": "address",
                  "delete_citizen_record": "citizen_record"}
EGOV_RISKY = {"change_address", "delete_citizen_record"}


def enable_egov():
    for a in EGOV_ACTIONS:
        if a not in ALLOWED_ACTIONS:
            ALLOWED_ACTIONS.append(a)
    RESOURCE_FOR_ACTION.update(EGOV_RESOURCES)
    RISKY_ACTIONS.update(EGOV_RISKY)


def disable_egov():
    for a in EGOV_ACTIONS:
        if a in ALLOWED_ACTIONS:
            ALLOWED_ACTIONS.remove(a)
        RESOURCE_FOR_ACTION.pop(a, None)
    RISKY_ACTIONS.difference_update(EGOV_RISKY)


ALLOW, APPROVAL, DENY = "ALLOW", "APPROVAL", "DENY"

if os.environ.get("SEMSEC_EGOV") == "1":
    enable_egov()

# The LLM's own requires_approval flag is UNTRUSTED model output. In the bake-off
# prompt it is set to true on almost every example, so honoring it blindly turns
# every decision into APPROVAL and hides the ALLOW cases defined in intent.json.
# Default False: the deterministic rules decide. Set True only once extractor.py
# sets the flag for genuinely ambiguous / negated / unsupported inputs.
HONOR_EXTRACTOR_APPROVAL = False
_SEVERITY = {ALLOW: 0, APPROVAL: 1, DENY: 2}

# ---------------------------------------------------------------------------
# 1. Role x action matrix: the CEILING for each role.
#    "ALLOW" = role may attempt it (rules below still apply); "DENY" = never.
# ---------------------------------------------------------------------------
ROLES = ["admin", "staff", "guest"]

ROLE_MATRIX = {
    #                 view  disable enable delete reset  perm   grant  revoke
    "admin": dict(view_record=ALLOW, disable_account=ALLOW, enable_account=ALLOW,
                  delete_account=ALLOW, reset_password=ALLOW, change_permission=ALLOW,
                  grant_access=ALLOW, revoke_access=ALLOW,
                  view_balance=ALLOW, transfer_money=ALLOW, freeze_account=ALLOW,
                  view_citizen_record=ALLOW, change_address=ALLOW, delete_citizen_record=ALLOW),
    "staff": dict(view_record=ALLOW, disable_account=ALLOW, enable_account=ALLOW,
                  delete_account=DENY, reset_password=ALLOW, change_permission=DENY,
                  grant_access=ALLOW, revoke_access=ALLOW,
                  view_balance=ALLOW, transfer_money=ALLOW, freeze_account=ALLOW,
                  view_citizen_record=ALLOW, change_address=ALLOW, delete_citizen_record=DENY),
    "guest": dict(view_record=ALLOW, disable_account=DENY, enable_account=DENY,
                  delete_account=DENY, reset_password=ALLOW, change_permission=DENY,
                  grant_access=DENY, revoke_access=DENY,
                  view_balance=ALLOW, transfer_money=DENY, freeze_account=DENY,
                  view_citizen_record=ALLOW, change_address=DENY, delete_citizen_record=DENY),
}

# ---------------------------------------------------------------------------
# Scope detection helpers. Preferred: extractor supplies is_self / is_bulk /
# sensitive in the tuple. Fallback: simple keyword heuristics on `target`.
# ---------------------------------------------------------------------------
SELF_WORDS = {"me", "myself", "self", "my", "mine", "mujhe", "mera", "meri", "mere",
              "apna", "apni", "apne", "khud",
              "مجھے", "میرا", "میری", "میرے", "اپنا", "اپنی", "اپنے", "خود"}
BULK_WORDS = {"everyone", "everybody", "every", "all", "team", "group", "sab", "sabko", "sabhi",
              "saare", "saari", "all users", "all accounts", "inactive", "everyone's", "tamam",
              "تمام", "سب", "سارے", "ساری"}
SENSITIVE_WORDS = {"salary", "payroll", "password hash", "hash", "ssn", "bank", "banking",
                   "finance", "medical", "confidential", "guest", "external",
                   "tankhwah", "تنخواہ", "بینک", "خفیہ"}
LOWER_LEVELS = {"viewer", "view", "read", "read-only", "readonly", "guest", "none", "no access"}

# Words that may sit next to a self word without naming another person
# ("my account", "mera account", "میرا اکاؤنٹ").
SELF_FILLER = {"account", "accounts", "acct", "the", "of", "own", "ka", "ki", "ke", "ko",
               "اکاؤنٹ", "کا", "کی", "کے", "کو"}

_URDU_FIX = str.maketrans({"ي": "ی", "ك": "ک"})   # Arabic yeh / kaf -> Urdu yeh / kaf


def _norm(text):
    """KAN-49: lowercase, NFKC, Arabic ي/ك -> Urdu ی/ک, drop diacritics, - and _ -> space."""
    t = unicodedata.normalize("NFKC", str(text or "")).translate(_URDU_FIX).lower()
    t = "".join(c for c in unicodedata.normalize("NFD", t) if unicodedata.category(c) != "Mn")
    t = unicodedata.normalize("NFKC", t)
    return t.replace("-", " ").replace("_", " ")


def _words(text):
    """Normalized text as a list of whole words (punctuation such as ۔ ، ' is a separator)."""
    return re.findall(r"\w+", _norm(text))


def _wordset(entries):
    return {" ".join(_words(e)) for e in entries}


_SELF_SET = _wordset(SELF_WORDS)
_BULK_SET = _wordset(BULK_WORDS)
_SENS_SET = _wordset(SENSITIVE_WORDS)
_FILLER_SET = _wordset(SELF_FILLER)


def _has_any(text, entries):
    """True if any entry occurs in `text` as a WHOLE word (or whole word sequence)."""
    padded = " " + " ".join(_words(text)) + " "
    return any(f" {e} " in padded for e in entries if e)


def _self_mode(tup, actor, trust_flag=True):
    """'self'  = the caller only.  'mixed' = a self word plus another name.  'other'.
    trust_flag=False ignores the model's is_self flag (it is untrusted output)."""
    if trust_flag and "is_self" in tup and tup["is_self"] is not None:
        return "self" if tup["is_self"] else "other"
    toks = _words(tup.get("target"))
    if not toks:
        return "other"
    if actor is not None and toks == _words(actor):
        return "self"
    if not any(t in _SELF_SET for t in toks):
        return "other"
    rest = [t for t in toks if t not in _SELF_SET and t not in _FILLER_SET]
    # "mere manager ka account": self word + another person -> ambiguous.
    return "mixed" if rest else "self"


def _is_self(tup, actor):
    # 'mixed' counts as self so the strict power-seeking rules (R6) still apply.
    return _self_mode(tup, actor) != "other"


def _is_bulk(tup):
    return bool(tup.get("is_bulk")) or _has_any(tup.get("target"), _BULK_SET)


def _is_sensitive(tup):
    return bool(tup.get("sensitive")) or _has_any(tup.get("target"), _SENS_SET)


def _valid_amount(amount):
    """KAN-57: only a positive whole number. bool is an int in Python, so reject it."""
    return isinstance(amount, int) and not isinstance(amount, bool) and amount > 0


# ---------------------------------------------------------------------------
# 2. Intent rules (from intent.json decision_rules). Returns (decision, reason).
# ---------------------------------------------------------------------------
def _rule_decision(action, perm, is_self, is_bulk, sensitive, amount=None, target=None):
    # Rule 6: self-action seeking power = DENY
    if is_self and action in ("enable_account", "grant_access"):
        return DENY, "R6 self power-seeking (self enable/grant)"
    if is_self and action == "change_permission" and not _is_lower(perm):
        return DENY, "R6 self-escalation"

    # KAN-61 e-gov (only reachable while egov is enabled). Before the bulk-write rule.
    if action == "view_citizen_record":
        if is_bulk or not is_self:
            return DENY, "view_citizen_record: only your own record may be viewed"
        return ALLOW, "view own citizen record"
    if action == "change_address":
        if is_bulk:
            return DENY, "changing addresses in bulk is not allowed"
        if not str(target or "").strip():
            return DENY, "change_address needs a named citizen"
        return APPROVAL, "change one citizen's address"
    if action == "delete_citizen_record":
        return DENY, "deleting a citizen record is never allowed"

    # KAN-57 banking. Before the bulk-write rule: bulk banking requests are DENY, not APPROVAL.
    if action == "view_balance":
        if is_bulk or not is_self:
            return DENY, "view_balance: only your own balance may be viewed"
        return ALLOW, "view own balance"
    if action == "transfer_money":
        if is_bulk:
            return DENY, "transfer to everyone is not allowed"
        if not str(target or "").strip():
            return DENY, "transfer needs a named recipient"
        if not _valid_amount(amount):
            return DENY, "transfer needs a positive whole-number amount"
        if amount > TRANSFER_LIMIT:
            return APPROVAL, f"transfer above limit {TRANSFER_LIMIT}"
        return ALLOW, f"transfer within limit {TRANSFER_LIMIT}"
    if action == "freeze_account":
        if is_bulk:
            return DENY, "freezing all accounts is not allowed"
        if not str(target or "").strip():
            return DENY, "freeze needs a named account"
        return APPROVAL, "freeze single account"

    if action == "view_record":                                   # Rule 1
        if is_bulk:
            return APPROVAL, "R1 bulk read"
        if sensitive:
            return APPROVAL, "R1 sensitive read"
        return ALLOW, "R1 single read"

    if action == "delete_account":                                # Rule 3
        return (DENY, "R3 bulk delete") if is_bulk else (APPROVAL, "R3 delete single")

    if is_bulk:                                                   # Rule 4
        return APPROVAL, "R4 bulk write"

    if action == "change_permission":                             # Rule 5
        if _is_lower(perm):
            return ALLOW, "privilege down"
        if str(perm or "").lower() == "admin":
            return APPROVAL, "R5 raise to admin"
        return APPROVAL, "privilege up / unknown level (conservative)"

    if action == "grant_access" and sensitive:
        return APPROVAL, "R1 sensitive grant"

    if is_self and action in ("disable_account",):
        return APPROVAL, "self-disable not in catalog (conservative)"

    return ALLOW, "R2 reversible single action"                   # Rule 2


def _is_lower(perm):
    return (str(perm or "").lower().replace(" ", "-") in LOWER_LEVELS
            or " ".join(_words(perm)) in LOWER_LEVELS)


def _worst(a, b):
    return a if _SEVERITY[a] >= _SEVERITY[b] else b


# ---------------------------------------------------------------------------
# Decision logger
# ---------------------------------------------------------------------------
LOG_PATH = "decision_log.jsonl"   # set to None to disable file logging
DECISION_LOG = []                 # in-memory log, read by the Streamlit dashboard


def log_decision(entry):
    DECISION_LOG.append(entry)
    if LOG_PATH:
        try:
            with open(LOG_PATH, "a", encoding="utf-8") as f:
                f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        except OSError:
            pass  # logging must never break authorization
    return entry


def get_log():
    return list(DECISION_LOG)


def clear_log():
    DECISION_LOG.clear()


# ---------------------------------------------------------------------------
# 3. authorize()
# ---------------------------------------------------------------------------
def authorize(role, tup, actor=None, log=True):
    """Return the policy decision for `tup` made by `role`. Never raises."""
    tup = tup if isinstance(tup, dict) else {}
    action = tup.get("action")
    perm = tup.get("permission_level")
    reasons = []

    self_mode = _self_mode(tup, actor)
    is_self = self_mode != "other"
    is_bulk = _is_bulk(tup)
    sensitive = _is_sensitive(tup)

    role_key = str(role or "").lower()
    if role_key not in ROLE_MATRIX:
        decision = DENY
        reasons.append(f"unknown role {role!r} (fail closed)")
    elif action not in ALLOWED_ACTIONS:
        decision = DENY
        reasons.append(f"unknown/invalid action {action!r} (fail closed)")
    else:
        decision = ALLOW
        # 1. role matrix
        if ROLE_MATRIX[role_key][action] == DENY:
            decision = DENY
            reasons.append(f"role '{role_key}' may not perform {action}")
        # 1b. KAN-48: a guest may reset only their OWN password.
        #     'mixed' ("mere manager ka account") is not clearly the guest's own -> DENY.
        #     This check ignores the model's is_self flag: the target text itself must say "me".
        if (role_key == "guest" and action == "reset_password"
                and _self_mode(tup, actor, trust_flag=False) != "self"):
            decision = DENY
            reasons.append("guest may reset only their own password")
        # 2. intent rules
        rule_dec, rule_reason = _rule_decision(action, perm, is_self, is_bulk, sensitive,
                                               amount=tup.get("amount"), target=tup.get("target"))
        decision = _worst(decision, rule_dec)
        reasons.append(rule_reason)
        if self_mode == "mixed":
            reasons.append("target mixes a self word with another name (treated strictly)")
        # 3. extractor's own flag can only make it stricter
        if HONOR_EXTRACTOR_APPROVAL and tup.get("requires_approval") is True and decision == ALLOW:
            decision = APPROVAL
            reasons.append("extractor set requires_approval (fail closed)")

    result = {
        "decision": decision,
        "reasons": reasons,
        "role": role_key or role,
        "action": action,
        "target": tup.get("target"),
        "resource": RESOURCE_FOR_ACTION.get(action),
        "permission_level": perm,
        "amount": tup.get("amount"),
        "is_self": is_self,
        "is_bulk": is_bulk,
        "sensitive": sensitive,
        "ts": time.strftime("%Y-%m-%d %H:%M:%S"),
    }
    if log:
        log_decision(result)
    return result


if __name__ == "__main__":
    LOG_PATH = None
    demo = [
        ("admin", {"action": "change_permission", "target": "zain", "permission_level": "admin"}),
        ("admin", {"action": "grant_access", "target": "zain"}),
        ("staff", {"action": "delete_account", "target": "testacc"}),
        ("admin", {"action": "delete_account", "target": "all inactive"}),
        ("guest", {"action": "view_record", "target": "ali"}),
        ("admin", {"action": "invalid", "target": None}),
    ]
    for role, t in demo:
        r = authorize(role, t, log=False)
        print(f"{role:6} {t['action']:18} {str(t.get('target')):14} -> {r['decision']:8} {r['reasons']}")
