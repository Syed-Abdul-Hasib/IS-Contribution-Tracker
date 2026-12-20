"""Tests for logging, editing and evidence files (turn 4)."""
import pytest

from app import create_app, db
from app.config import Config
from app.contributions.service import verify_version
from app.models import Contribution, ContributionVersion, Group, Membership, Task, User


class TestConfig(Config):
    TESTING = True
    SECRET_KEY = "test-secret"
    AES_KEY = "11" * 32
    HMAC_KEY = "22" * 32
    SQLALCHEMY_DATABASE_URI = "sqlite://"
    WTF_CSRF_ENABLED = False


@pytest.fixture
def app(tmp_path):
    TestConfig.UPLOAD_FOLDER = str(tmp_path / "uploads")
    app = create_app(TestConfig)
    with app.app_context():
        db.create_all()
        users = {}
        for name in ("leader", "alice", "bob", "instructor", "outsider"):
            users[name] = User(username=name, password_hash="x" * 60)
            db.session.add(users[name])
        db.session.flush()
        g1 = Group(name="G1", invite_code="code1", created_by=users["leader"].id)
        g2 = Group(name="G2", invite_code="code2", created_by=users["outsider"].id)
        db.session.add_all([g1, g2])
        db.session.flush()
        for name, group, role in [
            ("leader", g1, "leader"), ("alice", g1, "member"), ("bob", g1, "member"),
            ("instructor", g1, "instructor"), ("outsider", g2, "leader"),
        ]:
            db.session.add(Membership(user_id=users[name].id, group_id=group.id, role=role))
        db.session.add_all([
            Task(group_id=g1.id, title="T1", created_by=users["leader"].id),
            Task(group_id=g2.id, title="T2", created_by=users["outsider"].id),
        ])
        db.session.commit()
        app.ids = {name: user.id for name, user in users.items()}
    yield app


def login(app, client, name):
    with client.session_transaction() as session:
        session["_user_id"] = str(app.ids[name])
        session["_fresh"] = True


def contribute(client, summary="Wrote the login page", note="", **extra):
    return client.post(
        "/groups/1/tasks/1/contribute",
        data={"summary": summary, "note": note, **extra},
        content_type="multipart/form-data",
    )


@pytest.fixture
def alice(app):
    client = app.test_client()
    login(app, client, "alice")
    return client


def only_version(app):
    with app.app_context():
        return db.session.execute(db.select(ContributionVersion)).scalar_one()


# ---------------------------------------------------------------- task 1
def test_member_logs_work(app, alice):
    r = contribute(alice, note="my secret note")
    assert r.status_code == 302
    assert r.headers["Location"].endswith("/groups/1/contributions/1")
    page = alice.get("/groups/1/contributions/1").get_data(as_text=True)
    assert "Wrote the login page" in page
    assert "my secret note" in page
    assert "signature valid" in page


def test_note_is_encrypted_in_database(app, alice):
    contribute(alice, note="my secret note")
    version = only_version(app)
    assert version.note_encrypted
    assert b"my secret note" not in version.note_encrypted


def test_record_is_signed(app, alice):
    contribute(alice)
    with app.app_context():
        version = db.session.execute(db.select(ContributionVersion)).scalar_one()
        assert len(version.signature) == 64
        assert verify_version(version)
        version.summary = "changed by hand"
        assert not verify_version(version)


def test_only_author_sees_private_note(app, alice):
    contribute(alice, note="my secret note")
    bob = app.test_client()
    login(app, bob, "bob")
    page = bob.get("/groups/1/contributions/1").get_data(as_text=True)
    assert "Wrote the login page" in page
    assert "my secret note" not in page


def test_instructor_cannot_log_work(app):
    client = app.test_client()
    login(app, client, "instructor")
    assert contribute(client).status_code == 403


def test_outsider_cannot_log_work_or_view(app, alice):
    contribute(alice)
    client = app.test_client()
    login(app, client, "outsider")
    assert contribute(client).status_code == 403
    assert client.get("/groups/1/contributions/1").status_code == 403


def test_task_from_another_group_is_not_found(app, alice):
    r = alice.post("/groups/1/tasks/2/contribute", data={"summary": "x"})
    assert r.status_code == 404


def test_empty_or_long_summary_is_refused(app, alice):
    assert contribute(alice, summary="").status_code == 400
    assert contribute(alice, summary="x" * 201).status_code == 400
    with app.app_context():
        assert db.session.query(Contribution).count() == 0


def test_anonymous_is_sent_to_login(app):
    r = app.test_client().get("/groups/1/tasks/1/contribute")
    assert r.status_code == 302
    assert "/auth/login" in r.headers["Location"]


# ---------------------------------------------------------------- task 2
PDF = b"%PDF-1.4 evidence of my work"


def upload(name, data):
    import io

    return {"evidence": (io.BytesIO(data), name)}


def test_upload_is_hashed_and_encrypted_on_disk(app, alice):
    import hashlib
    import os

    assert contribute(alice, **upload("report.pdf", PDF)).status_code == 302
    version = only_version(app)
    with app.app_context():
        version = db.session.get(ContributionVersion, version.id)
        (evidence,) = version.files
        assert evidence.original_name == "report.pdf"
        assert evidence.sha256 == hashlib.sha256(PDF).hexdigest()
        assert evidence.stored_name != "report.pdf"
        path = os.path.join(app.config["UPLOAD_FOLDER"], evidence.stored_name)
        with open(path, "rb") as f:
            on_disk = f.read()
        assert b"evidence of my work" not in on_disk
        assert verify_version(version)


def test_uploads_are_outside_static(app):
    import os

    assert not os.path.abspath(app.config["UPLOAD_FOLDER"]).startswith(
        os.path.abspath(app.static_folder)
    )


@pytest.mark.parametrize(
    "name, data",
    [
        ("virus.exe", b"MZ\x90\x00"),            # type not on the list
        ("virus.pdf", b"MZ\x90\x00"),            # .exe renamed to .pdf
        ("photo.png", b"not really a png"),      # contents don't match
        ("notes.txt", b"\x00\x01binary"),        # binary pretending to be text
        ("empty.pdf", b""),                      # empty
        ("big.pdf", b"%PDF-" + b"x" * (5 * 1024 * 1024)),  # over 5 MB
    ],
)
def test_bad_uploads_are_refused(app, alice, name, data):
    import os

    assert contribute(alice, **upload(name, data)).status_code == 400
    with app.app_context():
        assert db.session.query(Contribution).count() == 0
    folder = app.config["UPLOAD_FOLDER"]
    assert not os.path.isdir(folder) or os.listdir(folder) == []


def test_path_in_file_name_is_stripped(app, alice):
    contribute(alice, **upload("../../etc/report.pdf", PDF))
    with app.app_context():
        version = db.session.execute(db.select(ContributionVersion)).scalar_one()
        assert version.files[0].original_name == "etc_report.pdf"


def test_request_over_10_mb_is_refused(app, alice):
    r = contribute(alice, **upload("huge.pdf", b"%PDF-" + b"x" * (11 * 1024 * 1024)))
    assert r.status_code == 413


# ---------------------------------------------------------------- task 3
def test_edit_adds_a_version_and_keeps_the_old_one(app, alice):
    contribute(alice, summary="first try", note="note one")
    r = alice.post(
        "/groups/1/contributions/1/edit",
        data={"summary": "second try", "note": "note two"},
        content_type="multipart/form-data",
    )
    assert r.status_code == 302
    with app.app_context():
        versions = db.session.execute(
            db.select(ContributionVersion).order_by(ContributionVersion.number)
        ).scalars().all()
        assert [v.summary for v in versions] == ["first try", "second try"]
        assert all(verify_version(v) for v in versions)
    page = alice.get("/groups/1/contributions/1").get_data(as_text=True)
    assert "Version 2" in page and "Version 1" in page


def test_edit_form_is_prefilled(app, alice):
    contribute(alice, summary="first try", note="note one")
    page = alice.get("/groups/1/contributions/1/edit").get_data(as_text=True)
    assert "first try" in page and "note one" in page


def test_other_member_cannot_edit(app, alice):
    contribute(alice)
    for name in ("bob", "leader", "instructor"):
        client = app.test_client()
        login(app, client, name)
        r = client.post("/groups/1/contributions/1/edit", data={"summary": "mine now"})
        assert r.status_code == 403, name
    with app.app_context():
        assert db.session.query(ContributionVersion).count() == 1


def test_outsider_cannot_edit(app, alice):
    contribute(alice)
    client = app.test_client()
    login(app, client, "outsider")
    r = client.post("/groups/2/contributions/1/edit", data={"summary": "x"})
    assert r.status_code == 404  # another group's record looks missing


def test_tampered_record_cannot_be_edited(app, alice):
    contribute(alice, summary="real work")
    with app.app_context():
        # Change the row behind the app's back, as an attacker with the DB file would.
        db.session.execute(db.text("UPDATE contribution_versions SET summary = 'fake'"))
        db.session.commit()
    r = alice.post("/groups/1/contributions/1/edit", data={"summary": "cover it up"})
    assert r.status_code == 302
    with app.app_context():
        assert db.session.query(ContributionVersion).count() == 1
    page = alice.get("/groups/1/contributions/1").get_data(as_text=True)
    assert "SIGNATURE FAILED" in page


def test_failed_edit_saves_nothing(app, alice):
    contribute(alice)
    r = alice.post(
        "/groups/1/contributions/1/edit",
        data={"summary": "second", **upload("virus.exe", b"MZ")},
        content_type="multipart/form-data",
    )
    assert r.status_code == 400
    with app.app_context():
        assert db.session.query(ContributionVersion).count() == 1


# ---------------------------------------------------------------- task 4
def stored_file(app):
    import os

    with app.app_context():
        version = db.session.execute(db.select(ContributionVersion)).scalar_one()
        evidence = version.files[0]
        return evidence.id, os.path.join(app.config["UPLOAD_FOLDER"], evidence.stored_name)


def test_group_members_can_download(app, alice):
    contribute(alice, **upload("report.pdf", PDF))
    file_id, _ = stored_file(app)
    for name in ("alice", "bob", "leader", "instructor"):
        client = app.test_client()
        login(app, client, name)
        r = client.get(f"/groups/1/evidence/{file_id}")
        assert r.status_code == 200, name
        assert r.data == PDF
        assert r.headers["Content-Type"] == "application/pdf"
        assert "attachment" in r.headers["Content-Disposition"]
        assert "report.pdf" in r.headers["Content-Disposition"]


def test_outsider_cannot_download(app, alice):
    contribute(alice, **upload("report.pdf", PDF))
    file_id, _ = stored_file(app)
    client = app.test_client()
    login(app, client, "outsider")
    assert client.get(f"/groups/1/evidence/{file_id}").status_code == 403
    assert client.get(f"/groups/2/evidence/{file_id}").status_code == 404
    assert app.test_client().get(f"/groups/1/evidence/{file_id}").status_code == 302


def test_swapped_file_is_refused(app, alice):
    from app.security import crypto

    contribute(alice, **upload("report.pdf", PDF))
    file_id, path = stored_file(app)
    # Replace the file on disk with another valid-looking encrypted file.
    with open(path, "wb") as f:
        f.write(crypto.encrypt(b"%PDF-1.4 fake", key=bytes.fromhex("11" * 32)))
    r = alice.get(f"/groups/1/evidence/{file_id}")
    assert r.status_code == 302
    assert b"fake" not in r.data


def test_changed_byte_on_disk_is_refused(app, alice):
    contribute(alice, **upload("report.pdf", PDF))
    file_id, path = stored_file(app)
    with open(path, "r+b") as f:
        f.seek(20)
        byte = f.read(1)
        f.seek(20)
        f.write(bytes([byte[0] ^ 1]))
    assert alice.get(f"/groups/1/evidence/{file_id}").status_code == 302


def test_missing_file_is_refused(app, alice):
    import os

    contribute(alice, **upload("report.pdf", PDF))
    file_id, path = stored_file(app)
    os.remove(path)
    assert alice.get(f"/groups/1/evidence/{file_id}").status_code == 302


def test_hash_changed_in_database_is_refused(app, alice):
    import hashlib

    contribute(alice, **upload("report.pdf", PDF))
    file_id, path = stored_file(app)
    fake = b"%PDF-1.4 fake"
    from app.security import crypto

    with app.app_context():
        evidence = db.session.execute(db.select(ContributionVersion)).scalar_one().files[0]
        with open(path, "wb") as f:
            f.write(crypto.encrypt(fake, aad=evidence.stored_name.encode()))
        # Attacker updates the hash too, but cannot update the HMAC signature.
        db.session.execute(
            db.text("UPDATE evidence_files SET sha256 = :h"),
            {"h": hashlib.sha256(fake).hexdigest()},
        )
        db.session.commit()
    assert alice.get(f"/groups/1/evidence/{file_id}").status_code == 302


def test_saving_without_changes_adds_no_version(app, alice):
    contribute(alice, summary="first try", note="note one")
    r = alice.post(
        "/groups/1/contributions/1/edit",
        data={"summary": "first try", "note": "note one"},
        content_type="multipart/form-data",
    )
    assert r.status_code == 302
    with app.app_context():
        assert db.session.query(ContributionVersion).count() == 1


# ------------------------------------------------- issue #7: 404s are logged
def denied_missing(app):
    from app.models import ActivityLog

    with app.app_context():
        return db.session.query(ActivityLog).filter_by(action="access_denied_missing").count()


@pytest.mark.parametrize("url", [
    "/groups/1/tasks/999/contribute",
    "/groups/1/tasks/2/contribute",        # a task of group 2
    "/groups/1/contributions/999",
    "/groups/1/evidence/999",
])
def test_id_guessing_is_logged(app, alice, url):
    assert alice.get(url).status_code == 404
    assert denied_missing(app) == 1


# ------------------------------------- issue #10: deleted rows are noticed
def edit(client, summary):
    return client.post(
        "/groups/1/contributions/1/edit",
        data={"summary": summary, "note": ""},
        content_type="multipart/form-data",
    )


def run_sql(app, statement):
    with app.app_context():
        db.session.execute(db.text(statement))
        db.session.commit()


def test_deleted_latest_version_is_shown_as_missing(app, alice):
    contribute(alice, summary="first")
    edit(alice, "second")
    run_sql(app, "DELETE FROM contribution_versions WHERE number = 2")
    page = alice.get("/groups/1/contributions/1").get_data(as_text=True)
    assert "MISSING" in page and "Version 2" in page


def test_cannot_edit_after_a_version_was_deleted(app, alice):
    contribute(alice, summary="first")
    edit(alice, "second")
    run_sql(app, "DELETE FROM contribution_versions WHERE number = 2")
    edit(alice, "third")
    with app.app_context():
        assert db.session.query(ContributionVersion).count() == 1


def test_report_lists_deleted_contribution(app, alice):
    contribute(alice, summary="first")
    run_sql(app, "DELETE FROM contribution_versions")
    run_sql(app, "DELETE FROM contributions")
    page = alice.get("/groups/1/reports/").get_data(as_text=True)
    assert "Contribution #1 is missing" in page


def test_verify_data_command(app, alice):
    runner = app.test_cli_runner()
    contribute(alice, summary="first")
    edit(alice, "second")
    assert runner.invoke(args=["verify-data"]).exit_code == 0

    run_sql(app, "DELETE FROM contribution_versions WHERE number = 2")
    result = runner.invoke(args=["verify-data"])
    assert result.exit_code == 1
    assert "contribution 1 version 2: missing" in result.output

    run_sql(app, "UPDATE tasks SET points = 99 WHERE id = 1")
    assert "task 1: signature failed" in runner.invoke(args=["verify-data"]).output


def test_upload_over_10_mb_gets_the_413_page(app, alice):
    import io

    big = io.BytesIO(b"x" * (10 * 1024 * 1024 + 1))
    r = contribute(alice, evidence=(big, "huge.txt"))
    assert r.status_code == 413
    assert "File too large" in r.get_data(as_text=True)
