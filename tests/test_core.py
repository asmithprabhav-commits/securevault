import sqlite3
from datetime import datetime, timedelta

import pytest

from securevault import core
from securevault.__main__ import main as cli

STRONG = "correct-horse-battery-staple-91"


@pytest.fixture
def db(tmp_path):
    path = str(tmp_path / "vault.db")
    core.init_db(path)
    return path


def events(db):
    return [e for _, e, _ in reversed(core.audit_log(path=db))]


# ------------------------------------------------------------ registration
def test_register_and_login(db):
    assert core.register("alice", STRONG, path=db).ok
    assert core.login("alice", STRONG, path=db).ok
    assert events(db) == ["REGISTER", "LOGIN_SUCCESS"]


def test_existing_account_cannot_be_overwritten(db):
    core.register("admin", STRONG, path=db)
    r = core.register("admin", "another-long-passphrase-77", path=db)
    assert not r.ok and "taken" in r.message
    assert core.login("admin", STRONG, path=db).ok                       # original password still works
    assert not core.login("admin", "another-long-passphrase-77", path=db).ok


@pytest.mark.parametrize("user,pw,msg", [
    ("", STRONG, "required"), ("bob", "", "required"), ("bob", "password1", "too weak"),
    ("bob", "bobbob2024", "too weak"), ("bad name!", STRONG, "Username must"), ("x" * 40, STRONG, "Username must"),
    ("bob", "a" * 73, "too long"),
])
def test_registration_validation(db, user, pw, msg):
    r = core.register(user, pw, path=db)
    assert not r.ok and msg in r.message


def test_password_over_bcrypt_limit_does_not_crash_login(db):
    core.register("carol", STRONG, path=db)
    assert not core.login("carol", "é" * 50, path=db).ok  # 100 bytes > 72


# ------------------------------------------------------------ roles / privilege
def test_signups_are_never_admin(db):
    core.register("admin", STRONG, path=db)          # even the username "admin"
    assert core.role_of("admin", path=db) == "user"


def test_promote_and_demote(db):
    core.register("dave", STRONG, path=db)
    assert core.set_role("dave", "admin", path=db) and core.role_of("dave", path=db) == "admin"
    assert core.set_role("dave", "user", path=db) and core.role_of("dave", path=db) == "user"
    assert not core.set_role("nobody", "admin", path=db)


def test_migration_from_old_schema(tmp_path):
    path = str(tmp_path / "old.db")
    with sqlite3.connect(path) as conn:  # schema before roles existed, with a user called admin
        conn.execute("CREATE TABLE users (username TEXT PRIMARY KEY, password TEXT)")
        conn.execute("INSERT INTO users VALUES ('admin', 'x')")
    core.init_db(path)
    assert core.role_of("admin", path=path) == "user"


def test_cli_create_admin(db, monkeypatch):
    monkeypatch.setattr(core, "DB_PATH", db)
    monkeypatch.setattr("getpass.getpass", lambda prompt="": STRONG)
    assert cli(["create-admin", "root_admin"]) == 0
    assert core.role_of("root_admin", path=db) == "admin"
    assert cli(["promote", "missing"]) == 1


# ------------------------------------------------------------ login protection
def test_lockout_after_repeated_failures(db):
    core.register("erin", STRONG, path=db)
    for _ in range(core.MAX_FAILED):
        assert core.login("erin", "wrong", path=db).message == "Invalid credentials."
    r = core.login("erin", STRONG, path=db)            # even the right password is refused now
    assert not r.ok and "Too many failed attempts" in r.message
    assert events(db)[-1] == "LOGIN_LOCKED"


def test_success_resets_the_counter(db):
    core.register("frank", STRONG, path=db)
    for _ in range(core.MAX_FAILED - 1):
        core.login("frank", "wrong", path=db)
    assert core.login("frank", STRONG, path=db).ok
    assert core.failed_logins_recent("frank", path=db) == 0


def test_old_failures_expire(db):
    later = datetime.now() + timedelta(minutes=core.LOCK_MINUTES + 1)
    for _ in range(core.MAX_FAILED):
        core.login("gina", "wrong", path=db)
    assert core.failed_logins_recent("gina", path=db) == core.MAX_FAILED
    assert core.failed_logins_recent("gina", path=db, now=later) == 0


def test_unknown_user_still_runs_bcrypt(db, monkeypatch):
    calls = []
    real = core.bcrypt.checkpw
    monkeypatch.setattr(core.bcrypt, "checkpw", lambda pw, h: calls.append(1) or real(pw, h))
    assert not core.login("ghost", "whatever", path=db).ok
    assert calls == [1]  # same work as a wrong password, so timing doesn't reveal which usernames exist


# ------------------------------------------------------------ reviews
def test_reviews(db):
    assert not core.add_review("alice", "   ", path=db).ok
    assert not core.add_review("alice", "x" * (core.MAX_REVIEW + 1), path=db).ok
    assert core.add_review("alice", "first", path=db).ok
    assert core.add_review("bob", "second", path=db).ok
    assert [c for _, c, _ in core.recent_reviews(path=db)] == ["second", "first"]
