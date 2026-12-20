"""Audit log, login hardening, sessions and access tests (round 2, turn 6)."""
import re
from datetime import timedelta

import bcrypt
import pytest
from sqlalchemy.exc import DatabaseError

from app import create_app, db
from app.config import Config
from app.models import ActivityLog, Group, Membership, Task, User, utcnow
from app.security import audit
from app.security.guard import group_member_required, role_required

PASSWORD = "correct-horse-1"


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = "test-secret"
    AES_KEY = "11" * 32
    HMAC_KEY = "22" * 32
    SQLALCHEMY_DATABASE_URI = "sqlite://"
    WTF_CSRF_ENABLED = False
    RATELIMIT_ENABLED = False  # switched on only in the rate-limit test


def make_app(tmp_path, **overrides):
    config = type("Cfg", (TestConfig,), {"UPLOAD_FOLDER": str(tmp_path / "up"), **overrides})
    app = create_app(config)

    @app.get("/groups/<int:group_id>/page")
    @group_member_required
    def page(group_id):
        return "ok"

    @app.get("/groups/<int:group_id>/leader-only")
    @role_required("leader")
    def leader_only(group_id):
        return "ok"

    with app.app_context():
        db.create_all()
        # A low bcrypt cost keeps the tests fast; verification works the same.
        pw = bcrypt.hashpw(PASSWORD.encode(), bcrypt.gensalt(rounds=4)).decode()
        users = {n: User(username=n, password_hash=pw) for n in ("alice", "leader", "outsider")}
        db.session.add_all(users.values())
        db.session.flush()
        g1 = Group(name="G1", invite_code="c1", created_by=users["leader"].id)
        g2 = Group(name="G2", invite_code="c2", created_by=users["outsider"].id)
        db.session.add_all([g1, g2])
        db.session.flush()
        for name, group, role in [("alice", g1, "member"), ("leader", g1, "leader"),
                                  ("outsider", g2, "leader")]:
            db.session.add(Membership(user_id=users[name].id, group_id=group.id, role=role))
        db.session.add(Task(group_id=g1.id, title="T", created_by=users["leader"].id))
        db.session.commit()
        app.ids = {n: u.id for n, u in users.items()}
    return app


@pytest.fixture
def app(tmp_path):
    return make_app(tmp_path)


def login(client, username="alice", password=PASSWORD, **kw):
    return client.post("/auth/login", data={"username": username, "password": password}, **kw)


def session_login(app, client, name):
    with client.session_transaction() as session:
        session["_user_id"] = str(app.ids[name])
        session["_fresh"] = True


def rows(app, action=None):
    with app.app_context():
        query = db.select(ActivityLog).order_by(ActivityLog.id)
        if action:
            query = query.where(ActivityLog.action == action)
        return db.session.execute(query).scalars().all()


def user_state(app, name="alice"):
    with app.app_context():
        user = db.session.execute(db.select(User).filter_by(username=name)).scalar_one()
        return user.failed_logins, user.locked_until


# ================================================================ audit chain
def test_log_event_writes_a_chained_row(app):
    with app.app_context():
        audit.log_event("one", "first", user_id=1, group_id=1)
        audit.log_event("two", "second")
    first, second = rows(app)
    assert first.prev_hash == "0" * 64
    assert second.prev_hash == first.entry_hash
    assert "first" in first.details and first.user_id == 1


def test_ip_address_is_logged_and_covered_by_the_hash(app):
    with app.test_request_context("/", environ_base={"REMOTE_ADDR": "203.0.113.9"}):
        audit.log_event("x", "d")
    assert "ip=203.0.113.9" in rows(app)[0].details


def test_chain_verifies_when_untouched(app):
    with app.app_context():
        for i in range(4):
            audit.log_event("e", str(i))
        ok, bad, count, head = audit.verify_log()
    assert (ok, bad, count) == (True, None, 4)
    assert head == rows(app)[-1].entry_hash


def test_empty_log_verifies(app):
    with app.app_context():
        assert audit.verify_log()[:3] == (True, None, 0)


def test_long_details_are_cut(app):
    with app.app_context():
        audit.log_event("e", "x" * 5000)
    assert len(rows(app)[0].details) <= audit.MAX_DETAILS


def test_log_event_never_raises(app, monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("db down")

    with app.app_context():
        monkeypatch.setattr(db.session, "add", boom)
        assert audit.log_event("e") is None  # no exception


def test_racing_writers_cannot_fork_the_chain(app):
    """Two rows with the same predecessor are refused by the unique index."""
    with app.app_context():
        audit.log_event("a")
        first = db.session.execute(db.select(ActivityLog)).scalar_one()
        db.session.add(ActivityLog(action="fork", prev_hash=first.prev_hash,
                                   entry_hash="f" * 64, details=""))
        with pytest.raises(Exception):
            db.session.commit()
        db.session.rollback()


# ======================================================= append-only triggers
def test_update_on_activity_log_is_blocked(app):
    with app.app_context():
        audit.log_event("e", "original")
        with pytest.raises(DatabaseError, match="append-only"):
            db.session.execute(db.text("UPDATE activity_log SET details = 'edited'"))
        db.session.rollback()
    assert "original" in rows(app)[0].details


def test_delete_on_activity_log_is_blocked(app):
    with app.app_context():
        audit.log_event("e")
        with pytest.raises(DatabaseError, match="append-only"):
            db.session.execute(db.text("DELETE FROM activity_log"))
        db.session.rollback()
    assert len(rows(app)) == 1


def test_orm_cannot_update_or_delete_either(app):
    with app.app_context():
        audit.log_event("e")
        entry = db.session.execute(db.select(ActivityLog)).scalar_one()
        entry.details = "changed"
        with pytest.raises(DatabaseError):
            db.session.commit()
        db.session.rollback()
        db.session.delete(db.session.execute(db.select(ActivityLog)).scalar_one())
        with pytest.raises(DatabaseError):
            db.session.commit()
        db.session.rollback()


def drop_triggers(app):
    with app.app_context():
        db.session.execute(db.text("DROP TRIGGER activity_log_no_update"))
        db.session.execute(db.text("DROP TRIGGER activity_log_no_delete"))
        db.session.commit()


def test_edit_after_dropping_trigger_is_found(app):
    with app.app_context():
        for i in range(4):
            audit.log_event("e", f"entry {i}")
    drop_triggers(app)  # what someone with database access would have to do first
    target = rows(app)[1].id
    with app.app_context():
        db.session.execute(db.text("UPDATE activity_log SET details = 'forged' WHERE id = :i"),
                           {"i": target})
        db.session.commit()
        ok, bad, _, _ = audit.verify_log()
    assert (ok, bad) == (False, target)


def test_deleted_entry_is_found(app):
    with app.app_context():
        for i in range(4):
            audit.log_event("e", f"entry {i}")
    drop_triggers(app)
    ids = [r.id for r in rows(app)]
    with app.app_context():
        db.session.execute(db.text("DELETE FROM activity_log WHERE id = :i"), {"i": ids[1]})
        db.session.commit()
        ok, bad, _, _ = audit.verify_log()
    assert (ok, bad) == (False, ids[2])  # the entry after the gap no longer links


def test_verify_chain_command(app):
    runner = app.test_cli_runner()
    with app.app_context():
        audit.log_event("e", "one")
        audit.log_event("e", "two")
    result = runner.invoke(args=["verify-chain"])
    assert result.exit_code == 0 and "chain intact" in result.output

    drop_triggers(app)
    target = rows(app)[0].id
    with app.app_context():
        db.session.execute(db.text("UPDATE activity_log SET action = 'x' WHERE id = :i"),
                           {"i": target})
        db.session.commit()
    result = runner.invoke(args=["verify-chain"])
    assert result.exit_code == 1
    assert f"id {target}" in result.output


def test_triggers_are_recreated_by_init_db(app):
    runner = app.test_cli_runner()
    result = runner.invoke(args=["init-db", "--yes"])
    assert result.exit_code == 0
    with app.app_context():
        audit.log_event("e")
        with pytest.raises(DatabaseError, match="append-only"):
            db.session.execute(db.text("DELETE FROM activity_log"))
        db.session.rollback()


# ============================================================ access control
def test_no_session_on_a_page_goes_to_login(app):
    r = app.test_client().get("/groups/1/page")
    assert r.status_code == 302 and "/auth/login" in r.headers["Location"]


def test_no_session_on_a_post_gives_401_and_is_logged(app):
    r = app.test_client().post("/groups/1/contributions/1/edit")
    assert r.status_code == 401
    assert "Login required" in r.get_data(as_text=True)
    assert rows(app, "unauthenticated_request")


def test_another_group_gives_403_and_is_logged(app):
    client = app.test_client()
    session_login(app, client, "outsider")
    assert client.get("/groups/1/page").status_code == 403
    logged = rows(app, "access_denied_group")
    assert logged and logged[0].user_id == app.ids["outsider"] and logged[0].group_id == 1


def test_member_on_leader_page_gives_403_and_is_logged(app):
    client = app.test_client()
    session_login(app, client, "alice")
    assert client.get("/groups/1/leader-only").status_code == 403
    assert rows(app, "access_denied_role")


# ==================================================================== CSRF
def test_login_without_csrf_token_gives_400(tmp_path):
    app = make_app(tmp_path, WTF_CSRF_ENABLED=True)
    r = login(app.test_client())
    assert r.status_code == 400
    assert "Bad Request" in r.get_data(as_text=True) or "400" in r.get_data(as_text=True)


def test_login_with_csrf_token_works(tmp_path):
    app = make_app(tmp_path, WTF_CSRF_ENABLED=True)
    client = app.test_client()
    page = client.get("/auth/login").get_data(as_text=True)
    token = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page).group(1)
    r = client.post("/auth/login", data={"username": "alice", "password": PASSWORD,
                                         "csrf_token": token})
    assert r.status_code == 302


# ============================================================ login / lockout
def test_successful_login_is_logged_and_resets_counter(app):
    client = app.test_client()
    login(client, password="wrong-password")
    assert user_state(app)[0] == 1
    assert login(client).status_code == 302
    assert user_state(app) == (0, None)
    assert rows(app, "login")


def test_failed_login_is_logged_without_the_password(app):
    login(app.test_client(), password="wrong-password-xyz")
    entry = rows(app, "login_failed")[0]
    assert entry.user_id == app.ids["alice"]
    assert "wrong-password-xyz" not in entry.details


def test_unknown_user_is_logged_and_gives_the_same_message(app):
    client = app.test_client()
    unknown = login(client, "nobody")
    known = login(client, "alice", "wrong-password")
    assert unknown.status_code == known.status_code == 401
    for response in (unknown, known):  # same message, so usernames cannot be guessed
        assert "Invalid username or password" in response.get_data(as_text=True)
    assert rows(app, "login_failed")[0].user_id is None


def test_sixth_wrong_password_is_locked_out(app):
    client = app.test_client()
    for _ in range(5):
        assert login(client, password="wrong-password").status_code == 401
    failures, locked_until = user_state(app)
    assert failures == 5 and locked_until > utcnow()
    assert rows(app, "account_locked")
    # Even the correct password is refused while locked.
    r = login(client)
    assert r.status_code == 401
    assert client.get("/").status_code == 302  # still not logged in
    assert rows(app, "login_blocked")


def test_attempts_while_locked_do_not_extend_the_lock(app):
    client = app.test_client()
    for _ in range(5):
        login(client, password="wrong-password")
    before = user_state(app)
    for _ in range(3):
        login(client, password="wrong-password")
    assert user_state(app) == before


def test_lock_ends_and_next_failure_locks_for_longer(app):
    client = app.test_client()
    for _ in range(5):
        login(client, password="wrong-password")
    first_lock = user_state(app)[1] - utcnow()  # about 60 seconds
    with app.app_context():  # pretend the lock has run out
        user = db.session.execute(db.select(User).filter_by(username="alice")).scalar_one()
        user.locked_until = utcnow() - timedelta(seconds=1)
        db.session.commit()
    login(client, password="wrong-password")  # the counter was not reset, so 6th failure
    failures, locked_until = user_state(app)
    assert failures == 6
    assert locked_until - utcnow() > first_lock  # about 120 seconds


def test_correct_password_after_lock_ends_resets_the_counter(app):
    client = app.test_client()
    for _ in range(5):
        login(client, password="wrong-password")
    with app.app_context():
        user = db.session.execute(db.select(User).filter_by(username="alice")).scalar_one()
        user.locked_until = utcnow() - timedelta(seconds=1)
        db.session.commit()
    assert login(client).status_code == 302
    assert user_state(app) == (0, None)


def test_lock_seconds_grow_and_are_capped(app):
    from app.auth.routes import _lock_seconds

    with app.app_context():
        values = [_lock_seconds(n) for n in range(1, 14)]
    assert values[:4] == [0, 0, 0, 0] and values[4:7] == [60, 120, 240]
    assert max(values) == 1800


def test_locking_one_user_does_not_lock_another(app):
    client = app.test_client()
    for _ in range(5):
        login(client, password="wrong-password")
    assert login(client, "leader").status_code == 302


# ============================================================ rate limiting
def test_login_is_rate_limited(tmp_path):
    app = make_app(tmp_path, RATELIMIT_ENABLED=True, LOGIN_RATE_LIMIT="3 per minute",
                   LOCKOUT_THRESHOLD=99)
    client = app.test_client()
    codes = [login(client, "nobody").status_code for _ in range(5)]
    assert codes == [401, 401, 401, 429, 429]
    assert "Too many requests" in login(client, "nobody").get_data(as_text=True)
    assert rows(app, "rate_limited")


def test_get_login_page_is_not_limited(tmp_path):
    app = make_app(tmp_path, RATELIMIT_ENABLED=True, LOGIN_RATE_LIMIT="1 per minute")
    client = app.test_client()
    assert all(client.get("/auth/login").status_code == 200 for _ in range(4))


# ====================================================== session and cookies
def test_session_cookie_flags(app):
    r = login(app.test_client())
    cookie = next(h for h in r.headers.getlist("Set-Cookie") if h.startswith("session="))
    assert "HttpOnly" in cookie
    assert "Secure" in cookie
    assert "SameSite=Lax" in cookie
    assert "Expires=" in cookie  # permanent session: has an expiry time


def test_session_lifetime_is_30_minutes(app):
    assert app.config["PERMANENT_SESSION_LIFETIME"] == timedelta(minutes=30)


def test_session_older_than_timeout_is_refused(app):
    client = app.test_client()
    assert login(client).status_code == 302
    assert client.get("/groups/1/page").status_code == 200
    # Pretend 30 quiet minutes have passed: the signed cookie is now too old.
    app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(seconds=-1)
    assert client.get("/groups/1/page").status_code == 302  # back to login


def test_logout_is_logged_and_ends_the_session(app):
    client = app.test_client()
    login(client)
    assert client.post("/auth/logout").status_code == 302
    assert client.get("/groups/1/page").status_code == 302
    assert rows(app, "logout")


def test_login_replaces_the_old_session(app):
    client = app.test_client()
    with client.session_transaction() as session:
        session["planted"] = "attacker-value"
    login(client)
    with client.session_transaction() as session:
        assert "planted" not in session


# ================================================== huge ids in URLs (F2)
@pytest.mark.parametrize("number", [2**31, 2**63, 2**63 - 1, 10**30])
def test_huge_id_in_url_is_a_clean_404(app, number):
    client = app.test_client()
    session_login(app, client, "alice")
    assert client.get(f"/groups/{number}/page").status_code == 404


def test_normal_ids_still_work(app):
    client = app.test_client()
    session_login(app, client, "alice")
    assert client.get("/groups/1/page").status_code == 200
    assert client.get(f"/groups/{2**31 - 1}/page").status_code == 403  # valid size, not a member


# ===================================================== keyed log chain (F5)
def test_log_chain_cannot_be_rebuilt_without_the_key(app):
    import hashlib
    import json

    with app.app_context():
        for i in range(3):
            audit.log_event("e", f"entry {i}")
    drop_triggers(app)
    with app.app_context():
        entries = db.session.execute(db.select(ActivityLog).order_by(ActivityLog.id)).scalars().all()
        previous = "0" * 64
        entries[0].details = "ip=1.2.3.4 | forged"
        for entry in entries:  # recompute every hash with plain SHA-256 (no key)
            payload = json.dumps(
                [previous, entry.timestamp.isoformat(), entry.user_id, entry.group_id,
                 entry.action, entry.details], separators=(",", ":")).encode()
            entry.prev_hash = previous
            entry.entry_hash = hashlib.sha256(payload).hexdigest()
            previous = entry.entry_hash
        db.session.commit()
        ok, bad, _, _ = audit.verify_log()
    assert ok is False and bad == entries[0].id


# ================================================ anchor and alerting (F6)
def run_check(app, anchor=None):
    args = ["verify-chain"] + (["--anchor", str(anchor)] if anchor else [])
    return app.test_cli_runner().invoke(args=args)


def test_anchor_is_created_and_updated(app, tmp_path):
    anchor = tmp_path / "anchor.txt"
    with app.app_context():
        audit.log_event("e", "one")
    first = run_check(app, anchor)
    assert first.exit_code == 0 and anchor.exists()
    count, head = anchor.read_text().split()
    assert count == "1" and len(head) == 64
    with app.app_context():
        audit.log_event("e", "two")
    assert run_check(app, anchor).exit_code == 0
    assert anchor.read_text().split()[0] == "2"


def test_cutting_off_the_newest_entries_is_caught_with_an_anchor(app, tmp_path):
    anchor = tmp_path / "anchor.txt"
    with app.app_context():
        for i in range(4):
            audit.log_event("e", f"entry {i}")
    assert run_check(app, anchor).exit_code == 0
    drop_triggers(app)
    last_two = [row.id for row in rows(app)][-2:]
    with app.app_context():
        db.session.execute(db.text("DELETE FROM activity_log WHERE id >= :i"), {"i": last_two[0]})
        db.session.commit()
    assert run_check(app).exit_code == 0          # the chain alone cannot see it
    result = run_check(app, anchor)               # the anchor can
    assert result.exit_code == 1
    assert "entries were removed" in result.output


def test_failed_check_does_not_overwrite_the_anchor(app, tmp_path):
    anchor = tmp_path / "anchor.txt"
    with app.app_context():
        for i in range(3):
            audit.log_event("e", str(i))
    run_check(app, anchor)
    saved = anchor.read_text()
    drop_triggers(app)
    with app.app_context():
        db.session.execute(db.text("DELETE FROM activity_log WHERE id = (SELECT MAX(id) FROM activity_log)"))
        db.session.commit()
    assert run_check(app, anchor).exit_code == 1
    assert anchor.read_text() == saved


def test_damaged_anchor_file_is_reported(app, tmp_path):
    anchor = tmp_path / "anchor.txt"
    anchor.write_text("not a valid anchor")
    with app.app_context():
        audit.log_event("e")
    result = run_check(app, anchor)
    assert result.exit_code == 1 and "unreadable or damaged" in result.output


def test_clean_check_exits_zero_and_tamper_exits_one(app):
    with app.app_context():
        audit.log_event("e", "one")
        audit.log_event("e", "two")
    assert run_check(app).exit_code == 0
    drop_triggers(app)
    first = rows(app)[0].id
    with app.app_context():
        db.session.execute(db.text("UPDATE activity_log SET action = 'x' WHERE id = :i"), {"i": first})
        db.session.commit()
    assert run_check(app).exit_code == 1
