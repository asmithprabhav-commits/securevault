"""SecureVault core: accounts, login protection, audit log and reviews (no Streamlit code here).

Every function opens its own short-lived SQLite connection, so concurrent Streamlit sessions
never share a cursor.
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta

import bcrypt
from zxcvbn import zxcvbn

DB_PATH = os.getenv("SECUREVAULT_DB", "secure_vault.db")
MAX_FAILED = int(os.getenv("SECUREVAULT_MAX_FAILED", 5))          # failed logins before a lockout
LOCK_MINUTES = int(os.getenv("SECUREVAULT_LOCK_MINUTES", 15))     # window and lockout length
MIN_STRENGTH = 3                                                   # zxcvbn score 0-4
MAX_USERNAME = 32
MAX_PASSWORD_BYTES = 72                                            # bcrypt's hard limit
MAX_REVIEW = 1000

# compared against when the user doesn't exist, so a missing account takes as long as a wrong password
_DUMMY_HASH = bcrypt.hashpw(b"timing-equaliser", bcrypt.gensalt())


@dataclass
class Result:
    ok: bool
    message: str


def connect(path: str | None = None) -> sqlite3.Connection:
    return sqlite3.connect(path or DB_PATH, timeout=10)


def init_db(path: str | None = None) -> None:
    with closing(connect(path)) as conn, conn:
        conn.executescript("""
            CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password TEXT);
            CREATE TABLE IF NOT EXISTS audit_logs (timestamp TEXT, event TEXT, username TEXT);
            CREATE TABLE IF NOT EXISTS reviews (username TEXT, content TEXT, timestamp TEXT);
            CREATE INDEX IF NOT EXISTS idx_audit_user_time ON audit_logs (username, timestamp);
        """)
        cols = {r[1] for r in conn.execute("PRAGMA table_info(users)")}
        if "role" not in cols:  # databases from before roles existed: everyone becomes a normal user
            conn.execute("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user'")


def log_event(event: str, username: str = "System", path: str | None = None) -> None:
    with closing(connect(path)) as conn, conn:
        conn.execute("INSERT INTO audit_logs VALUES (?, ?, ?)", (datetime.now().isoformat(" "), event, username))


def check_password_strength(password: str, username: str = "") -> Result:
    if not password:
        return Result(False, "Password is required.")
    if len(password.encode("utf-8")) > MAX_PASSWORD_BYTES:
        return Result(False, f"Password is too long (max {MAX_PASSWORD_BYTES} bytes).")
    s = zxcvbn(password, user_inputs=[username] if username else [])
    if s["score"] < MIN_STRENGTH:
        hint = s["feedback"]["warning"] or "Use a longer password with mixed words, numbers or symbols."
        return Result(False, f"Password is too weak. {hint}")
    return Result(True, "Strong enough.")


def _hash(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def register(username: str, password: str, role: str = "user", path: str | None = None) -> Result:
    username = (username or "").strip()
    if not username or not password:
        return Result(False, "Username and password are required.")
    if len(username) > MAX_USERNAME or not username.replace("_", "").replace("-", "").replace(".", "").isalnum():
        return Result(False, f"Username must be up to {MAX_USERNAME} letters, digits, '.', '_' or '-'.")
    strength = check_password_strength(password, username)
    if not strength.ok:
        return strength
    try:
        with closing(connect(path)) as conn, conn:
            # plain INSERT: an existing username is never overwritten (that was an account takeover)
            conn.execute("INSERT INTO users (username, password, role) VALUES (?, ?, ?)",
                         (username, _hash(password), role))
    except sqlite3.IntegrityError:
        log_event("REGISTER_DUPLICATE_BLOCKED", username, path)
        return Result(False, "That username is already taken.")
    log_event("REGISTER" if role == "user" else "ADMIN_CREATED", username, path)
    return Result(True, "Account created.")


def failed_logins_recent(username: str, path: str | None = None, now: datetime | None = None) -> int:
    since = ((now or datetime.now()) - timedelta(minutes=LOCK_MINUTES)).isoformat(" ")
    with closing(connect(path)) as conn:
        last_ok = conn.execute("SELECT MAX(timestamp) FROM audit_logs WHERE username = ? AND event = 'LOGIN_SUCCESS'",
                               (username,)).fetchone()[0]
        start = max(since, last_ok) if last_ok else since  # a successful login resets the counter
        return conn.execute("SELECT COUNT(*) FROM audit_logs WHERE username = ? AND event = 'LOGIN_FAILED' "
                            "AND timestamp > ?", (username, start)).fetchone()[0]


def login(username: str, password: str, path: str | None = None) -> Result:
    username = (username or "").strip()[:MAX_USERNAME]
    if failed_logins_recent(username, path) >= MAX_FAILED:
        log_event("LOGIN_LOCKED", username, path)
        return Result(False, f"Too many failed attempts. Try again in {LOCK_MINUTES} minutes.")
    with closing(connect(path)) as conn:
        row = conn.execute("SELECT password FROM users WHERE username = ?", (username,)).fetchone()
    stored = row[0].encode("utf-8") if row else _DUMMY_HASH
    pw = (password or "").encode("utf-8")
    ok = len(pw) <= MAX_PASSWORD_BYTES and bcrypt.checkpw(pw, stored) and row is not None
    log_event("LOGIN_SUCCESS" if ok else "LOGIN_FAILED", username or "unknown", path)
    return Result(True, "Welcome back!") if ok else Result(False, "Invalid credentials.")


def role_of(username: str, path: str | None = None) -> str | None:
    with closing(connect(path)) as conn:
        row = conn.execute("SELECT role FROM users WHERE username = ?", (username,)).fetchone()
    return row[0] if row else None


def set_role(username: str, role: str, path: str | None = None) -> bool:
    with closing(connect(path)) as conn, conn:
        changed = conn.execute("UPDATE users SET role = ? WHERE username = ?", (role, username)).rowcount
    if changed:
        log_event(f"ROLE_SET_{role.upper()}", username, path)
    return bool(changed)


def add_review(username: str, content: str, path: str | None = None) -> Result:
    content = (content or "").strip()
    if not content:
        return Result(False, "Write something first.")
    if len(content) > MAX_REVIEW:
        return Result(False, f"Reviews are limited to {MAX_REVIEW} characters.")
    with closing(connect(path)) as conn, conn:
        conn.execute("INSERT INTO reviews VALUES (?, ?, ?)", (username, content, datetime.now().isoformat(" ")))
    return Result(True, "Review added!")


def recent_reviews(limit: int = 50, path: str | None = None) -> list[tuple[str, str, str]]:
    with closing(connect(path)) as conn:
        return conn.execute("SELECT username, content, timestamp FROM reviews ORDER BY timestamp DESC LIMIT ?",
                            (limit,)).fetchall()


def audit_log(limit: int = 200, path: str | None = None) -> list[tuple[str, str, str]]:
    with closing(connect(path)) as conn:
        return conn.execute("SELECT timestamp, event, username FROM audit_logs ORDER BY timestamp DESC LIMIT ?",
                            (limit,)).fetchall()
