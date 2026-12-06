"""Authentication layer in vms_db.py (SQLite)."""
import os
import sys
import time

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import vms_db  # noqa: E402

PW = "Str0ngPassword!"


@pytest.fixture()
def db(tmp_path):
    return str(tmp_path / "t.db")


def make(db, name="alice", email="alice@example.com", pw=PW):
    return vms_db.create_user(name, email, "Alice Example", pw, db_path=db)


def test_first_user_is_admin_then_operators(db):
    assert make(db)["role"] == "admin"
    assert make(db, "bob", "bob@example.com")["role"] == "operator"


def test_password_is_hashed_not_stored(db):
    make(db)
    row = vms_db.get_db_connection(db).execute("SELECT password_hash FROM users").fetchone()
    assert PW not in row[0] and row[0].startswith("scrypt$")


def test_login_by_username_or_email_and_session_lookup(db):
    make(db)
    s = vms_db.login("alice", PW, db_path=db)
    assert vms_db.get_user_for_token(s["token"], db_path=db)["username"] == "alice"
    assert vms_db.login("ALICE@example.com", PW, db_path=db)["user"]["username"] == "alice"


def test_token_is_stored_hashed(db):
    make(db)
    s = vms_db.login("alice", PW, db_path=db)
    stored = vms_db.get_db_connection(db).execute("SELECT token_hash FROM sessions").fetchone()[0]
    assert s["token"] not in stored


def test_wrong_password_and_unknown_user_give_same_message(db):
    make(db)
    with pytest.raises(vms_db.AuthError) as a:
        vms_db.login("alice", "nope", db_path=db)
    with pytest.raises(vms_db.AuthError) as b:
        vms_db.login("ghost", "nope", db_path=db)
    assert a.value.message == b.value.message and a.value.status == b.value.status == 401


def test_lockout_after_repeated_failures(db):
    make(db)
    for _ in range(vms_db.MAX_FAILED_ATTEMPTS):
        with pytest.raises(vms_db.AuthError):
            vms_db.login("alice", "bad", db_path=db)
    with pytest.raises(vms_db.AuthError) as e:
        vms_db.login("alice", PW, db_path=db)  # correct password but locked
    assert e.value.status == 429


def test_logout_and_expiry_invalidate_session(db):
    make(db)
    s = vms_db.login("alice", PW, db_path=db)
    vms_db.logout(s["token"], db_path=db)
    assert vms_db.get_user_for_token(s["token"], db_path=db) is None
    s2 = vms_db.login("alice", PW, db_path=db)
    c = vms_db.get_db_connection(db)
    c.execute("UPDATE sessions SET expires_at = ?", (time.time() - 1,))
    c.commit()
    assert vms_db.get_user_for_token(s2["token"], db_path=db) is None


@pytest.mark.parametrize("kw", [
    {"pw": "short1A"}, {"pw": "alllowercase123"}, {"pw": "NoDigitsHereAtAll"},
    {"name": "a!"}, {"email": "not-an-email"},
])
def test_validation_rejects_bad_input(db, kw):
    with pytest.raises(vms_db.AuthError):
        make(db, **kw)


def test_duplicate_username_or_email_rejected(db):
    make(db)
    with pytest.raises(vms_db.AuthError) as e:
        make(db, "ALICE", "other@example.com")
    assert e.value.status == 409
