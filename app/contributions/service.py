
"""Encryption, signing and file storage for contributions."""

import os
import re
import secrets

from flask import current_app
from werkzeug.utils import secure_filename

from .. import db
from ..models import (
    ActivityLog,
    Contribution,
    ContributionVersion,
    EvidenceFile,
    Task,
    utcnow,
)
from ..security import crypto

MAX_FILE_SIZE = 5 * 1024 * 1024  # 5 MB


def _is_text(data):
    if b"\x00" in data:
        return False
    try:
        data.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return True


def _is_zip(data):
    return data.startswith(b"PK\x03\x04")


# extension -> (MIME type sent on download, check on the file's first bytes)
ALLOWED_FILES = {
    "pdf": ("application/pdf", lambda d: d.startswith(b"%PDF-")),
    "png": ("image/png", lambda d: d.startswith(b"\x89PNG\r\n\x1a\n")),
    "jpg": ("image/jpeg", lambda d: d.startswith(b"\xff\xd8\xff")),
    "jpeg": ("image/jpeg", lambda d: d.startswith(b"\xff\xd8\xff")),
    "txt": ("text/plain", _is_text),
    "md": ("text/markdown", _is_text),
    "zip": ("application/zip", _is_zip),
    "docx": (
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        _is_zip,
    ),
    "pptx": (
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        _is_zip,
    ),
    "xlsx": (
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        _is_zip,
    ),
}


class UploadError(Exception):
    """The uploaded file is not allowed. The message is safe to show."""


# ---------------------------------------------------------------------
# Contribution version integrity
# ---------------------------------------------------------------------

def note_aad(contribution_id, number):
    """Ties an encrypted note to its contribution and version, so it can't be moved."""
    return f"contribution:{contribution_id}:v{number}".encode()


def version_record(version):
    """Every field the HMAC signature protects."""
    contribution = version.contribution
    return {
        "contribution_id": contribution.id,
        "task_id": contribution.task_id,
        "user_id": contribution.user_id,
        "number": version.number,
        "summary": version.summary,
        "note_encrypted": version.note_encrypted,
        "created_at": version.created_at,
        # The file hashes are signed too, so swapping a hash in the database shows.
        "files": sorted(
            [f.stored_name, f.sha256, f.size] for f in version.files
        ),
    }


def sign_version(version):
    version.signature = crypto.sign_record(version_record(version))


def verify_version(version):
    return crypto.verify_record(version_record(version), version.signature)


# The log lines written by the contribute and edit routes:
#   "contribution 5 on task 2"   (version 1)
#   "contribution 5 version 3"
_LOGGED_VERSION = re.compile(r"contribution (\d+) (?:on task \d+|version (\d+))")


def logged_versions(group_id=None, contribution_id=None):
    """Versions the audit log says were saved: {(contribution_id, number): log entry}.

    The log is append-only and hash-chained, so it is the record to compare the
    data with: a version can be deleted from its table, but not from the log.
    """
    query = (
        db.select(ActivityLog)
        .where(ActivityLog.action.in_(("contribution_created", "contribution_edited")))
        .order_by(ActivityLog.id)
    )
    if group_id is not None:
        query = query.where(ActivityLog.group_id == group_id)
    if contribution_id is not None:
        query = query.where(ActivityLog.details.contains(f"contribution {contribution_id} "))

    found = {}
    for entry in db.session.execute(query).scalars():
        match = _LOGGED_VERSION.search(entry.details)
        if not match:
            continue
        key = (int(match.group(1)), int(match.group(2) or 1))
        if contribution_id is None or key[0] == contribution_id:
            found[key] = entry
    return found


def missing_versions(contribution, logged):
    """Version numbers that should exist but are not in the database.

    A version is missing if the log says it was saved, or if it is a gap in the
    numbering (numbers are signed, so they cannot be shifted to close a gap).
    """
    have = {version.number for version in contribution.versions}
    expected = {number for (cid, number) in logged if cid == contribution.id}
    if have:
        expected |= set(range(1, max(have) + 1))
    return sorted(expected - have)


def new_version(contribution, summary, note):
    """Add the next version (not signed yet: sign after files are attached)."""
    last = db.session.execute(
        db.select(db.func.max(ContributionVersion.number)).filter_by(
            contribution_id=contribution.id
        )
    ).scalar()
    number = (last or 0) + 1

    version = ContributionVersion(
        contribution=contribution,
        number=number,
        summary=summary,
        created_at=utcnow(),
    )

    if note:
        version.note_encrypted = crypto.encrypt_note(
            note, aad=note_aad(contribution.id, number)
        )

    db.session.add(version)
    return version


def read_note(version):
    """Decrypted note, or None if there is none or it fails to decrypt."""
    if version.note_encrypted is None:
        return None

    try:
        return crypto.decrypt_note(
            version.note_encrypted,
            aad=note_aad(version.contribution_id, version.number),
        )
    except crypto.CryptoError:
        return None


# ---------------------------------------------------------------------
# Evidence file handling
# ---------------------------------------------------------------------

def read_upload(storage):
    """Check an uploaded file. Returns (safe name, bytes, MIME type)."""
    name = secure_filename(storage.filename or "")
    extension = name.rsplit(".", 1)[-1].lower() if "." in name else ""

    if extension not in ALLOWED_FILES:
        raise UploadError("That file type is not allowed.")

    data = storage.read(MAX_FILE_SIZE + 1)

    if not data:
        raise UploadError("The file is empty.")

    if len(data) > MAX_FILE_SIZE:
        raise UploadError("The file is larger than 5 MB.")

    mime_type, looks_right = ALLOWED_FILES[extension]

    # Check the contents, not just the name: a renamed .exe is refused.
    if not looks_right(data):
        raise UploadError("The file's contents do not match its type.")

    return name, data, mime_type


def evidence_path(stored_name):
    return os.path.join(current_app.config["UPLOAD_FOLDER"], stored_name)


def store_evidence(version, name, data, mime_type):
    """Encrypt the file to disk under a random name and add its row.

    Returns the path written, so the caller can delete it if the database
    transaction fails.
    """
    stored_name = secrets.token_hex(16)
    path = evidence_path(stored_name)

    blob = crypto.encrypt(data, aad=stored_name.encode())

    with open(path, "xb") as f:  # "x": never overwrite an existing file
        f.write(blob)

    db.session.add(
        EvidenceFile(
            version=version,
            original_name=name,
            stored_name=stored_name,
            sha256=crypto.sha256_bytes(data),
            size=len(data),
            mime_type=mime_type,
            uploaded_at=utcnow(),
        )
    )

    return path


def remove_files(paths):
    for path in paths:
        try:
            os.remove(path)
        except OSError:
            pass


def get_evidence(group_id, file_id):
    """An evidence file, only if it belongs to a task in this group."""
    return db.session.execute(
        db.select(EvidenceFile)
        .join(
            ContributionVersion,
            EvidenceFile.version_id == ContributionVersion.id,
        )
        .join(
            Contribution,
            ContributionVersion.contribution_id == Contribution.id,
        )
        .join(Task, Contribution.task_id == Task.id)
        .where(EvidenceFile.id == file_id, Task.group_id == group_id)
    ).scalar_one_or_none()


def open_evidence(evidence):
    """Decrypt a stored file and check it. Returns the bytes, or None if
    the file is missing, was replaced, or its hash or signature does not match."""
    try:
        with open(evidence_path(evidence.stored_name), "rb") as f:
            blob = f.read()

        data = crypto.decrypt(blob, aad=evidence.stored_name.encode())

    except (OSError, crypto.CryptoError):
        return None

    if crypto.sha256_bytes(data) != evidence.sha256:
        return None

    # The hash in the database is itself covered by the version's signature.
    if not verify_version(evidence.version):
        return None

    return data
