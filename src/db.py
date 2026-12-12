"""
db.py - the mock database. Owner: Irab.  (KAN-18)

In-memory SQLite: it lives while the program runs and resets on restart,
so every demo starts clean. Five tables:
    users    - who is TALKING to the system (the caller) and their role
    accounts - the things actions are applied TO
    access   - which account has access to which resource
    bank_accounts - mock balances in whole PKR for the banking domain (KAN-58)
    approvals - requests held for a human, and what was decided (KAN-66)

SECURITY NOTE: every query uses ? placeholders, never f-strings, so a name like
"x'; DROP TABLE accounts;--" is treated as plain text (no SQL injection).
"""

import sqlite3
import threading

_conn = sqlite3.connect(":memory:", check_same_thread=False)
_conn.row_factory = sqlite3.Row
_lock = threading.RLock()   # Streamlit runs each session in its own thread


def init_db():
    """Create empty tables. Calling it again wipes everything (basically a reset)."""
    _conn.executescript("""
        DROP TABLE IF EXISTS users;
        DROP TABLE IF EXISTS accounts;
        DROP TABLE IF EXISTS access;
        DROP TABLE IF EXISTS bank_accounts;
        DROP TABLE IF EXISTS approvals;

        CREATE TABLE users (
            username TEXT PRIMARY KEY,
            role     TEXT NOT NULL CHECK (role IN ('admin', 'staff', 'guest'))
        );
        CREATE TABLE accounts (
            username         TEXT PRIMARY KEY,
            status           TEXT NOT NULL DEFAULT 'active'
                             CHECK (status IN ('active', 'disabled')),
            permission_level TEXT NOT NULL DEFAULT 'viewer'
        );
        CREATE TABLE access (
            username TEXT NOT NULL,
            resource TEXT NOT NULL,
            PRIMARY KEY (username, resource)
        );
        CREATE TABLE bank_accounts (
            username TEXT PRIMARY KEY,
            balance  INTEGER NOT NULL DEFAULT 0
                     CHECK (typeof(balance) = 'integer' AND balance >= 0),
            status   TEXT NOT NULL DEFAULT 'active'
                     CHECK (status IN ('active', 'frozen'))
        );
        CREATE TABLE approvals (
            id          INTEGER PRIMARY KEY AUTOINCREMENT,
            requester   TEXT NOT NULL,
            role        TEXT NOT NULL,
            instruction TEXT NOT NULL,
            tuple       TEXT NOT NULL,
            status      TEXT NOT NULL DEFAULT 'pending'
                        CHECK (status IN ('pending', 'approved', 'rejected')),
            decided_by  TEXT,
            outcome     TEXT,
            created_at  TEXT NOT NULL DEFAULT (datetime('now', 'localtime')),
            decided_at  TEXT
        );
    """)
    _conn.commit()


def run(sql, params=()):
    """Run one query. Returns a list of dicts (empty for INSERT/UPDATE/DELETE)."""
    with _lock:
        cur = _conn.execute(sql, params)
        rows = [dict(row) for row in cur.fetchall()]
        _conn.commit()
        return rows


def run_atomic(statements):
    """Run several writes as ONE unit. `statements` is a list of (sql, params).
    Each must change exactly one row. If any does not, or any raises, everything
    is undone and False is returned, so a transfer can never half-finish."""
    with _lock:
        try:
            with _conn:                     # commits on success, rolls back on error
                for sql, params in statements:
                    if _conn.execute(sql, params).rowcount != 1:
                        raise sqlite3.IntegrityError("expected exactly one changed row")
        except sqlite3.Error:
            return False
        return True


def _name(username):
    return str(username).strip().lower()


def get_user_role(username):
    """Role of a caller ('admin' / 'staff' / 'guest'), or None if unknown."""
    rows = run("SELECT role FROM users WHERE username = ?", (_name(username),))
    return rows[0]["role"] if rows else None


def get_account(username):
    """One account as a dict, or None if it does not exist."""
    rows = run("SELECT * FROM accounts WHERE username = ?", (_name(username),))
    return rows[0] if rows else None


def list_accounts():
    return run("SELECT * FROM accounts ORDER BY username")


def get_bank_account(username):
    """One bank account as a dict, or None if it does not exist."""
    rows = run("SELECT * FROM bank_accounts WHERE username = ?", (_name(username),))
    return rows[0] if rows else None


def list_bank_accounts():
    return run("SELECT * FROM bank_accounts ORDER BY username")


init_db()   # ready to use as soon as it is imported


if __name__ == "__main__":
    run("INSERT INTO users VALUES (?, ?)", ("alice", "admin"))
    run("INSERT INTO accounts (username) VALUES (?)", ("zara",))
    print("role of Alice :", get_user_role("Alice"))
    print("zara         :", get_account("ZARA"))
    print("nobody        :", get_account("nobody"))
    print("injection     :", get_account("x'; DROP TABLE accounts;--"))
    print("accounts still exist:", list_accounts())
