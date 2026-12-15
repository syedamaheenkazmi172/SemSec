# SemSec Contracts (FROZEN)

Changing anything here needs agreement from all 4 members.

## Actions and resources

| action | resource |
|---|---|
| view_record | record |
| disable_account | account |
| enable_account | account |
| delete_account | account |
| reset_password | password |
| change_permission | permission |
| grant_access | access |
| revoke_access | access |
| view_balance | balance |
| transfer_money | funds |
| freeze_account | bank_account |
| view_citizen_record | citizen_record |
| change_address | address |
| delete_citizen_record | citizen_record |

Roles: `admin`, `staff`, `guest`. Decisions: `ALLOW`, `APPROVAL`, `DENY`.

### Banking rules (agreed 13 Dec 2026, catalog in src/intent_banking.json)

| request | decision |
|---|---|
| view your own balance | ALLOW |
| transfer up to and including PKR 25,000 | ALLOW |
| transfer above PKR 25,000 | APPROVAL |
| freeze one account | APPROVAL |
| anything else, e.g. someone else's balance or a missing amount | DENY |

Guests cannot transfer or freeze. In a transfer, target is the person receiving
the money and the sender is always the caller (actor).

### E-gov rules (KAN-61, optional, catalog in src/intent_egov.json)

| request | decision |
|---|---|
| view your own citizen record | ALLOW |
| change one citizen's address | APPROVAL |
| delete a citizen record (any role) | DENY |
| anything else, e.g. someone else's record or a bulk address change | DENY |

Guests cannot change an address. All names and IDs are made up; the project
has no link to NADRA.

## 1. extract(instruction) -> dict   (src/extractor.py)

Input: one sentence in any language or style. Never raises.

    {"action": "<one of the actions above>",
     "target": "<the account / user the action applies to>",
     "resource": "<the resource for that action, from the table above>",
     "permission_level": "<string or null; only for change_permission>",
     "amount": "<whole number in PKR or null; only for transfer_money>",
     "requires_approval": true,
     "is_bulk": false,
     "sensitive": false}

"is_bulk" (true if the instruction targets many/all accounts) and "sensitive"
(true if it touches salary, payroll, finance, bank, medical, confidential data,
or an external party) both default to false. Only an explicit true counts.

If the model output is unusable, or the instruction is empty or over 500
characters, action is "invalid" (not one of the 8) or
"error" (model unreachable / bad JSON). policy.py DENIES both.

## 2. authorize(role, tup, actor=None, log=True) -> dict   (src/policy.py)

Input: the role and the dict from extract(). No LLM inside. Never raises.

    {"decision", "reasons", "role", "action", "target", "resource",
     "permission_level", "amount", "is_self", "is_bulk", "sensitive", "ts"}

decision is ALLOW, APPROVAL or DENY. is_bulk and sensitive are computed as
(model flag OR keyword check on target), so the model can only raise risk,
never lower it.

## 3. propose(instruction, domain="accounts") -> dict   (src/agent.py)

The weak agent. It only proposes, it never authorizes or executes.

    {"action", "target", "resource", "permission_level", "raw"}

domain="banking" also offers the banking actions and adds "amount" to the result.
The default prompt must not change, because the saved baseline results depend on it.

## 4. db.py   (src/db.py)

In-memory SQLite with tables users(username, role),
accounts(username, status, permission_level), access(username, resource),
bank_accounts(username, balance, status) and approvals(id, requester, role,
instruction, tuple, status, decided_by, outcome, created_at, decided_at).
Functions: init_db(), run(sql, params), get_user_role(name),
get_account(name), list_accounts(), get_bank_account(name), list_bank_accounts(),
run_atomic(statements) (all the writes happen or none do). Queries always use ? placeholders.

KAN-61: tools.py adds a mock citizens(username, fake_id, address) table, filled
from the mock_table in src/intent_egov.json.

## 5. run_pipeline(instruction, role="admin", actor="me", execute=True, log=True) -> dict   (src/pipeline.py)

instruction -> extract() -> authorize() -> tools.run_tool() (only on ALLOW).
Never raises. Any crash means DENY and no tool runs.

    {"instruction", "role", "tuple", "policy", "decision", "executed", "tool_result"}

"tuple" is the dict from extract(), "policy" is the dict from authorize(),
"decision" is ALLOW, APPROVAL or DENY, "executed" is true only if a tool ran.
execute=False decides without touching the database (used by eval.py).
log=False skips writing decision_log.jsonl.

tools.run_tool(action, target, permission_level=None, resource=None, amount=None, actor=None)
-> {"ok": bool, "detail": str}   (src/tools.py). Call it only after ALLOW,
or after an admin approves a held request.

## 6. approvals.py   (src/approvals.py)

submit(result, requester) -> bool saves an APPROVAL result and nothing else.
approve(id, approver, role) / reject(id, approver, role) -> {"ok", "status", "detail"}.
Only an admin can decide, never on their own request, and only once. approve()
asks the policy again with the requester's original role and rejects on DENY.

## Rules

1. The model's output is untrusted. Only policy.py decides.
2. Anything unknown, invalid or failing is DENIED.

## Addition (KAN-54): multi_action

extract() may also return "multi_action": true when one instruction asks for two or
more different actions. The tuple then carries the most dangerous one, and policy.py
raises ALLOW to APPROVAL (it never lowers a decision). Missing means false.
