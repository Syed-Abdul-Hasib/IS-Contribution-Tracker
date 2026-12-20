"""Database tables."""
from datetime import datetime, timezone

import bcrypt
from flask_login import UserMixin

from . import db, login_manager

ROLES = ("instructor", "leader", "member")
TASK_STATUSES = ("open", "in_progress", "done")


def utcnow():
    """Current time in UTC, stored without a timezone (SQLite has none)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(UserMixin, db.Model):
    __tablename__ = "users"

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(40), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(60), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    # Used by the login lockout.
    failed_logins = db.Column(db.Integer, nullable=False, default=0)
    locked_until = db.Column(db.DateTime)

    memberships = db.relationship("Membership", back_populates="user")

    def set_password(self, password):
        self.password_hash = bcrypt.hashpw(password.encode(), bcrypt.gensalt()).decode()

    def check_password(self, password):
        data = password.encode()
        if len(data) > 72:  # bcrypt rejects longer input; it can never match
            return False
        return bcrypt.checkpw(data, self.password_hash.encode())

    def __repr__(self):
        return f"<User {self.username}>"


class Group(db.Model):
    __tablename__ = "groups"

    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    invite_code = db.Column(db.String(16), unique=True, nullable=False)
    created_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    memberships = db.relationship("Membership", back_populates="group")
    tasks = db.relationship("Task", back_populates="group")


class Membership(db.Model):
    """A user's role inside one group."""

    __tablename__ = "memberships"
    __table_args__ = (
        db.UniqueConstraint("user_id", "group_id"),
        db.CheckConstraint(f"role IN {ROLES}", name="ck_membership_role"),
    )

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    group_id = db.Column(db.Integer, db.ForeignKey("groups.id"), nullable=False)
    role = db.Column(db.String(12), nullable=False, default="member")
    joined_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    # HMAC of the row (see security/signing.py), so a hand-edited role shows.
    signature = db.Column(db.String(64))

    user = db.relationship("User", back_populates="memberships")
    group = db.relationship("Group", back_populates="memberships")


class Task(db.Model):
    __tablename__ = "tasks"
    __table_args__ = (
        db.CheckConstraint("points > 0", name="ck_task_points"),
        db.CheckConstraint(f"status IN {TASK_STATUSES}", name="ck_task_status"),
    )

    id = db.Column(db.Integer, primary_key=True)
    group_id = db.Column(db.Integer, db.ForeignKey("groups.id"), nullable=False)
    title = db.Column(db.String(120), nullable=False)
    description = db.Column(db.Text, nullable=False, default="")
    points = db.Column(db.Integer, nullable=False, default=1)
    deadline = db.Column(db.DateTime)
    status = db.Column(db.String(12), nullable=False, default="open")
    assigned_to = db.Column(db.Integer, db.ForeignKey("users.id"))
    created_by = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    # HMAC of the row (see security/signing.py), so hand-edited points/deadline show.
    signature = db.Column(db.String(64))

    group = db.relationship("Group", back_populates="tasks")
    assignee = db.relationship("User", foreign_keys=[assigned_to])
    contributions = db.relationship("Contribution", back_populates="task")


class Contribution(db.Model):
    """One member's work on one task. Edits add a new version."""

    __tablename__ = "contributions"

    id = db.Column(db.Integer, primary_key=True)
    task_id = db.Column(db.Integer, db.ForeignKey("tasks.id"), nullable=False)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    task = db.relationship("Task", back_populates="contributions")
    user = db.relationship("User")
    versions = db.relationship(
        "ContributionVersion",
        back_populates="contribution",
        order_by="ContributionVersion.number",
    )


class ContributionVersion(db.Model):
    """A saved version of a contribution. Old versions are never changed."""

    __tablename__ = "contribution_versions"
    __table_args__ = (db.UniqueConstraint("contribution_id", "number"),)

    id = db.Column(db.Integer, primary_key=True)
    contribution_id = db.Column(
        db.Integer, db.ForeignKey("contributions.id"), nullable=False
    )
    number = db.Column(db.Integer, nullable=False)
    summary = db.Column(db.String(200), nullable=False)
    # Private note, AES-256-GCM: nonce + ciphertext + tag.
    note_encrypted = db.Column(db.LargeBinary)
    created_at = db.Column(db.DateTime, nullable=False, default=utcnow)
    # HMAC-SHA256 of the version's fields, so a change made outside the app shows.
    signature = db.Column(db.String(64), nullable=False)

    contribution = db.relationship("Contribution", back_populates="versions")
    files = db.relationship("EvidenceFile", back_populates="version")


class EvidenceFile(db.Model):
    """An uploaded file, stored encrypted on disk under a random name."""

    __tablename__ = "evidence_files"

    id = db.Column(db.Integer, primary_key=True)
    version_id = db.Column(
        db.Integer, db.ForeignKey("contribution_versions.id"), nullable=False
    )
    original_name = db.Column(db.String(255), nullable=False)
    stored_name = db.Column(db.String(64), unique=True, nullable=False)
    sha256 = db.Column(db.String(64), nullable=False)  # hash of the original file
    size = db.Column(db.Integer, nullable=False)
    mime_type = db.Column(db.String(100), nullable=False)
    uploaded_at = db.Column(db.DateTime, nullable=False, default=utcnow)

    version = db.relationship("ContributionVersion", back_populates="files")


class ActivityLog(db.Model):
    """Append-only, hash-chained record of everything that happens."""

    __tablename__ = "activity_log"

    id = db.Column(db.Integer, primary_key=True)
    timestamp = db.Column(db.DateTime, nullable=False, default=utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"))  # empty for unknown users
    group_id = db.Column(db.Integer, db.ForeignKey("groups.id"))
    action = db.Column(db.String(50), nullable=False)
    details = db.Column(db.Text, nullable=False, default="")
    prev_hash = db.Column(db.String(64), nullable=False)
    entry_hash = db.Column(db.String(64), unique=True, nullable=False)


@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))
