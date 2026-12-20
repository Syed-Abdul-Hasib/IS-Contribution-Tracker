"""Shared setup for the attack scripts.

Every script builds its own throwaway copy of the app (a temporary database,
a temporary uploads folder and fresh random keys), attacks it over HTTP, and
prints one line per attack:

    [HELD ]   the defence stopped the attack
    [BROKE]   the attack worked: this is a bug, report it
    [BEFORE]  control experiment: what a naive app would do (not our code)
    [LIMIT]   a known limit of the design, explained in the report
    [INFO ]   extra information

Nothing here touches your real database or your .env file.
"""
import atexit
import io
import logging
import os
import re
import secrets
import shutil
import sqlite3
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import create_app, db  # noqa: E402
from app.config import Config  # noqa: E402
from app.models import (  # noqa: E402
    ActivityLog, Contribution, ContributionVersion, EvidenceFile,
    Group, Membership, Task, User,
)

USE_COLOUR = sys.stdout.isatty() or os.environ.get("FORCE_COLOR") == "1"
COLOURS = {"HELD ": "32", "BROKE": "1;31", "BEFORE": "33", "LIMIT": "35", "INFO ": "36"}


def paint(text, code):
    return f"\033[{code}m{text}\033[0m" if USE_COLOUR else text


# --------------------------------------------------------------------------
# Reporting
# --------------------------------------------------------------------------
class Report:
    def __init__(self, title, prefix):
        self.prefix = prefix
        self.n = 0
        self.counts = {"HELD ": 0, "BROKE": 0, "LIMIT": 0}
        print()
        print(paint("=" * 78, "1"))
        print(paint(f" {title}", "1"))
        print(paint("=" * 78, "1"))

    def section(self, text):
        print()
        print(paint(f"-- {text}", "1"))

    def _line(self, tag, text, detail=""):
        self.counts[tag] = self.counts.get(tag, 0) + 1
        label = paint(f"[{tag}]", COLOURS[tag])
        self.n += 1
        ident = f"{self.prefix}-{self.n:02d}"
        print(f" {label} {ident}  {text}")
        if detail:
            print(f"{'':16}{detail}")

    def held(self, text, detail=""):
        self._line("HELD ", text, detail)

    def broke(self, text, detail=""):
        self._line("BROKE", text, detail)

    def limit(self, text, detail=""):
        self._line("LIMIT", text, detail)

    def before(self, text, detail=""):
        print(f" {paint('[BEFORE]', COLOURS['BEFORE'])}        {text}")
        if detail:
            print(f"{'':16}{detail}")

    def info(self, text):
        print(f" {paint('[INFO ]', COLOURS['INFO ']) }        {text}")

    def check(self, text, ok, detail=""):
        (self.held if ok else self.broke)(text, detail)
        return ok

    def status(self, text, response, expected):
        """Attack whose defence is an HTTP status code."""
        expected = (expected,) if isinstance(expected, int) else tuple(expected)
        got = response.status_code
        want = " or ".join(str(code) for code in expected)
        return self.check(text, got in expected, f"expected {want}, got {got}")

    def summary(self):
        held, broke = self.counts["HELD "], self.counts["BROKE"]
        print()
        print(paint("-" * 78, "1"))
        line = f" Defence held: {held}   Attacks that worked: {broke}"
        if self.counts.get("LIMIT"):
            line += f"   Known limits shown: {self.counts['LIMIT']}"
        print(paint(line, "1;31" if broke else "1;32"))
        print(paint("-" * 78, "1"))
        return 1 if broke else 0


# --------------------------------------------------------------------------
# A browser that behaves like a real user (cookies, CSRF tokens)
# --------------------------------------------------------------------------
class Browser:
    def __init__(self, lab, name=None):
        self.lab = lab
        self.name = name
        self.client = lab.app.test_client()

    def get(self, url, **kw):
        return self.client.get(url, **kw)

    def token(self):
        for url in ("/groups/join", "/auth/login"):
            page = self.client.get(url).get_data(as_text=True)
            found = re.search(r'name="csrf_token"[^>]*value="([^"]+)"', page)
            if found:
                return found.group(1)
        raise RuntimeError("no CSRF token found")

    def post(self, url, data=None, files=None, csrf=True, **kw):
        data = dict(data or {})
        if csrf:
            data.setdefault("csrf_token", self.token())
        if files:
            for field, (filename, content) in files.items():
                data[field] = (io.BytesIO(content), filename)
            kw["content_type"] = "multipart/form-data"
        return self.client.post(url, data=data, **kw)

    def login(self, username, password, next_url=None):
        url = "/auth/login" + (f"?next={next_url}" if next_url else "")
        return self.post(url, {"username": username, "password": password})


# --------------------------------------------------------------------------
# The throwaway lab
# --------------------------------------------------------------------------
class Lab:
    """Two groups, six users, three contributions, two evidence files."""

    PEOPLE = {
        # name: (group, role)
        "leader": (1, "leader"), "alice": (1, "member"), "bob": (1, "member"),
        "instructor": (1, "instructor"), "boss": (2, "leader"), "mallory": (2, "member"),
    }

    def __init__(self, keep=None):
        keep = ("--keep" in sys.argv) if keep is None else keep
        self.tmp = tempfile.mkdtemp(prefix="attack-lab-")
        if keep:
            print(f"(keeping lab files in {self.tmp})")
        else:
            atexit.register(shutil.rmtree, self.tmp, ignore_errors=True)
        self.db_path = os.path.join(self.tmp, "lab.db")
        self.upload_dir = os.path.join(self.tmp, "uploads")
        self.aes_key = secrets.token_hex(32)
        self.hmac_key = secrets.token_hex(32)
        self.passwords = {name: secrets.token_urlsafe(10) for name in self.PEOPLE}

        settings = {
            "SECRET_KEY": secrets.token_hex(32),
            "AES_KEY": self.aes_key,
            "HMAC_KEY": self.hmac_key,
            "SQLALCHEMY_DATABASE_URI": "sqlite:///" + self.db_path,
            "UPLOAD_FOLDER": self.upload_dir,
            "WTF_CSRF_ENABLED": True,   # real CSRF protection stays on
            "RATELIMIT_ENABLED": False,  # many attempts in a row: tested elsewhere
            "TESTING": False,            # errors become the real generic error pages
        }
        self.app = create_app(type("LabConfig", (Config,), settings))
        self.app.logger.setLevel(logging.CRITICAL)  # keep server tracebacks out of the output
        self.ids = {}
        with self.app.app_context():
            db.create_all()
            self._seed_users()
        self._seed_contributions()

    # ---- setup ----------------------------------------------------------
    def _seed_users(self):
        users = {}
        for name in self.PEOPLE:
            user = User(username=name)
            user.set_password(self.passwords[name])
            db.session.add(user)
            users[name] = user
        db.session.flush()
        g1 = Group(name="Group One", invite_code="invite-one", created_by=users["leader"].id)
        g2 = Group(name="Group Two", invite_code="invite-two", created_by=users["boss"].id)
        db.session.add_all([g1, g2])
        db.session.flush()
        for name, (group_number, role) in self.PEOPLE.items():
            group = g1 if group_number == 1 else g2
            db.session.add(Membership(user_id=users[name].id, group_id=group.id, role=role))
        tasks = [
            Task(group_id=g1.id, title="Task 1", points=3, assigned_to=users["alice"].id,
                 created_by=users["leader"].id),
            Task(group_id=g1.id, title="Task 2", points=2, assigned_to=users["bob"].id,
                 created_by=users["leader"].id),
            Task(group_id=g2.id, title="Task 3", points=1, assigned_to=users["mallory"].id,
                 created_by=users["boss"].id),
        ]
        db.session.add_all(tasks)
        db.session.commit()
        self.ids.update({f"user_{n}": u.id for n, u in users.items()})
        self.ids.update({"g1": g1.id, "g2": g2.id})

    def _seed_contributions(self):
        self.SECRET_NOTE = "ALICE-PRIVATE-NOTE-" + secrets.token_hex(4)
        alice, bob, mallory = (self.browser(n) for n in ("alice", "bob", "mallory"))
        self.log_work(alice, 1, 1, "Alice wrote the introduction", self.SECRET_NOTE,
                      ("intro.txt", b"Alice's original evidence file.\n"))
        self.log_work(bob, 1, 2, "Bob drew the diagrams")
        self.log_work(mallory, 2, 3, "Mallory tested group two", "mallory note",
                      ("mallory.txt", b"Mallory's evidence.\n"))
        with self.app.app_context():
            self.ids["c1"], self.ids["c2"], self.ids["c3"] = [
                c.id for c in db.session.execute(db.select(Contribution).order_by(Contribution.id)).scalars()
            ]
            files = db.session.execute(db.select(EvidenceFile).order_by(EvidenceFile.id)).scalars().all()
            self.ids["f1"], self.ids["f2"] = files[0].id, files[1].id

    # ---- helpers --------------------------------------------------------
    def browser(self, name=None):
        """A browser, logged in as `name` if given."""
        browser = Browser(self, name)
        if name:
            response = browser.login(name, self.passwords[name])
            assert response.status_code == 302, f"could not log in as {name}"
        return browser

    def log_work(self, browser, group_id, task_id, summary, note="", file=None, extra=None):
        data = {"summary": summary, "note": note, **(extra or {})}
        files = {"evidence": file} if file else None
        return browser.post(f"/groups/{group_id}/tasks/{task_id}/contribute", data, files)

    def sql(self, query, params=()):
        """Raw SQL on the database file: an attacker who can reach the file."""
        connection = sqlite3.connect(self.db_path)
        try:
            rows = connection.execute(query, params).fetchall()
            connection.commit()
            return rows
        finally:
            connection.close()

    def stored_names(self):
        return sorted(os.listdir(self.upload_dir))

    def log_rows(self):
        return self.sql(
            "SELECT id, user_id, group_id, action, details FROM activity_log ORDER BY id"
        )

    def log_count(self, action_prefix):
        return sum(1 for row in self.log_rows() if row[3].startswith(action_prefix))

    def newest_log_action(self):
        rows = self.log_rows()
        return rows[-1][3] if rows else None

    def table_counts(self):
        return {
            table: self.sql(f"SELECT COUNT(*) FROM {table}")[0][0]
            for table in ("users", "groups", "memberships", "tasks", "contributions",
                          "contribution_versions", "evidence_files")
        }

    def all_signatures_valid(self):
        from app.contributions.service import verify_version

        with self.app.app_context():
            versions = db.session.execute(db.select(ContributionVersion)).scalars().all()
            return all(verify_version(v) for v in versions)

    def new_evidence(self, browser, group_id, task_id, text):
        """Upload a fresh evidence file. Returns (contribution_id, file_id, stored_name)."""
        self.log_work(browser, group_id, task_id, "Fresh upload", "",
                      ("proof.txt", text.encode()))
        with self.app.app_context():
            file = db.session.execute(
                db.select(EvidenceFile).order_by(EvidenceFile.id.desc())
            ).scalars().first()
            contribution_id = file.version.contribution_id
            return contribution_id, file.id, file.stored_name
