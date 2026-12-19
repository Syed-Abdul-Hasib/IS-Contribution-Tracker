"""Tests for app/security/guard.py, using a throwaway in-memory database."""
import pytest
from flask import g, jsonify

from app import create_app, db
from app.config import Config
from app.models import Contribution, Group, Membership, Task, User
from app.security import guard
from app.security.guard import (
    get_contribution, group_member_required, owner_required, role_required,
)

AES = "11" * 32
HMAC = "22" * 32


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = "test-secret"
    AES_KEY = AES
    HMAC_KEY = HMAC
    SQLALCHEMY_DATABASE_URI = "sqlite://"
    WTF_CSRF_ENABLED = False


@pytest.fixture
def app(tmp_path):
    TestConfig.UPLOAD_FOLDER = str(tmp_path / "uploads")
    app = create_app(TestConfig)

    @app.get("/groups/<int:group_id>/page")
    @group_member_required
    def page(group_id):
        return jsonify(role=g.membership.role)

    @app.get("/groups/<int:group_id>/leader-only")
    @role_required("leader")
    def leader_only(group_id):
        return "ok"

    @app.get("/groups/<int:group_id>/report")
    @role_required("leader", "instructor")
    def report(group_id):
        return "ok"

    @app.post("/groups/<int:group_id>/contributions/<int:contribution_id>/guard-test")
    @owner_required(get_contribution, "contribution_id")
    def edit(group_id, contribution_id):
        return jsonify(id=g.object.id)

    @app.get("/no-group-in-url")
    @group_member_required
    def broken():
        return "should never run"

    with app.app_context():
        db.create_all()
        ids = {}
        for name in ("leader", "alice", "bob", "outsider", "instructor", "other_leader"):
            # Guard tests never log in with a password, so skip slow bcrypt.
            user = User(username=name, password_hash="x" * 60)
            db.session.add(user)
            ids[name] = user
        db.session.flush()
        g1 = Group(name="G1", invite_code="code1", created_by=ids["leader"].id)
        g2 = Group(name="G2", invite_code="code2", created_by=ids["other_leader"].id)
        db.session.add_all([g1, g2])
        db.session.flush()
        for user, group, role in [
            ("leader", g1, "leader"), ("alice", g1, "member"), ("bob", g1, "member"),
            ("instructor", g1, "instructor"), ("other_leader", g2, "leader"),
        ]:
            db.session.add(Membership(user_id=ids[user].id, group_id=group.id, role=role))
        t1 = Task(group_id=g1.id, title="T1", created_by=ids["leader"].id)
        t2 = Task(group_id=g2.id, title="T2", created_by=ids["other_leader"].id)
        db.session.add_all([t1, t2])
        db.session.flush()
        c_alice = Contribution(task_id=t1.id, user_id=ids["alice"].id)
        c_other = Contribution(task_id=t2.id, user_id=ids["other_leader"].id)
        db.session.add_all([c_alice, c_other])
        db.session.commit()
        app.ids = {
            "g1": g1.id, "g2": g2.id, "c_alice": c_alice.id, "c_other": c_other.id,
            **{name: u.id for name, u in ids.items()},
        }
    return app


@pytest.fixture
def denied(monkeypatch):
    """Collect every call to log_event made by the guard."""
    calls = []
    monkeypatch.setattr(guard, "log_event", lambda action, **kw: calls.append((action, kw)))
    return calls


def client_for(app, username=None):
    client = app.test_client()
    if username:
        with client.session_transaction() as session:
            session["_user_id"] = str(app.ids[username])
            session["_fresh"] = True
    return client


# ---- login ---------------------------------------------------------------
def test_anonymous_is_sent_to_login(app):
    resp = client_for(app).get(f"/groups/{app.ids['g1']}/page")
    assert resp.status_code == 302
    assert "/login" in resp.headers["Location"]


# ---- group check ---------------------------------------------------------
def test_member_can_open_own_group(app):
    resp = client_for(app, "alice").get(f"/groups/{app.ids['g1']}/page")
    assert resp.status_code == 200
    assert resp.get_json() == {"role": "member"}


def test_non_member_gets_403_and_is_logged(app, denied):
    resp = client_for(app, "outsider").get(f"/groups/{app.ids['g1']}/page")
    assert resp.status_code == 403
    assert denied[0][0] == "access_denied_group"
    assert denied[0][1]["user_id"] == app.ids["outsider"]


def test_member_of_another_group_cannot_open_this_group(app, denied):
    resp = client_for(app, "other_leader").get(f"/groups/{app.ids['g1']}/page")
    assert resp.status_code == 403


def test_route_without_group_id_fails_closed(app):
    resp = client_for(app, "alice").get("/no-group-in-url")
    assert resp.status_code == 500  # never runs the view


# ---- role check ----------------------------------------------------------
def test_leader_passes_leader_only(app):
    assert client_for(app, "leader").get(f"/groups/{app.ids['g1']}/leader-only").status_code == 200


def test_member_cannot_act_as_leader(app, denied):
    resp = client_for(app, "alice").get(f"/groups/{app.ids['g1']}/leader-only")
    assert resp.status_code == 403
    assert denied[0][0] == "access_denied_role"


def test_leader_of_another_group_is_not_a_leader_here(app):
    resp = client_for(app, "other_leader").get(f"/groups/{app.ids['g1']}/leader-only")
    assert resp.status_code == 403


def test_instructor_is_not_a_leader_but_can_view_report(app):
    c = client_for(app, "instructor")
    assert c.get(f"/groups/{app.ids['g1']}/leader-only").status_code == 403
    assert c.get(f"/groups/{app.ids['g1']}/report").status_code == 200


def test_member_cannot_view_report(app):
    assert client_for(app, "alice").get(f"/groups/{app.ids['g1']}/report").status_code == 403


def test_role_required_needs_a_role():
    with pytest.raises(ValueError):
        role_required()


# ---- ownership check -----------------------------------------------------
def edit_url(app, group, contribution):
    return f"/groups/{app.ids[group]}/contributions/{app.ids[contribution]}/guard-test"


def test_author_can_edit_own_contribution(app):
    resp = client_for(app, "alice").post(edit_url(app, "g1", "c_alice"))
    assert resp.status_code == 200
    assert resp.get_json() == {"id": app.ids["c_alice"]}


def test_other_member_cannot_edit_it(app, denied):
    resp = client_for(app, "bob").post(edit_url(app, "g1", "c_alice"))
    assert resp.status_code == 403
    assert denied[0][0] == "access_denied_owner"


def test_leader_cannot_edit_a_members_contribution(app):
    assert client_for(app, "leader").post(edit_url(app, "g1", "c_alice")).status_code == 403


def test_outsider_cannot_edit(app):
    assert client_for(app, "outsider").post(edit_url(app, "g1", "c_alice")).status_code == 403


def test_group_id_in_url_cannot_be_swapped_to_reach_another_group(app, denied):
    # other_leader is in g2 and owns c_other, but tries it through g1's URL.
    resp = client_for(app, "other_leader").post(edit_url(app, "g1", "c_other"))
    assert resp.status_code == 403  # not a member of g1
    # alice (in g1) tries to reach g2's record through her own group's URL.
    resp = client_for(app, "alice").post(edit_url(app, "g1", "c_other"))
    assert resp.status_code == 404  # query is scoped by group_id
    assert denied[-1][0] == "access_denied_missing"


def test_missing_contribution_gives_404(app):
    resp = client_for(app, "alice").post(f"/groups/{app.ids['g1']}/contributions/99999/guard-test")
    assert resp.status_code == 404


def test_anonymous_cannot_edit(app):
    assert client_for(app).post(edit_url(app, "g1", "c_alice")).status_code == 401


# ---- scoped lookups ------------------------------------------------------
def test_scoped_lookups_respect_group_id(app):
    with app.app_context():
        assert get_contribution(app.ids["g1"], app.ids["c_alice"]) is not None
        assert get_contribution(app.ids["g2"], app.ids["c_alice"]) is None
        assert get_contribution(app.ids["g1"], app.ids["c_other"]) is None
