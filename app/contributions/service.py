"""Encryption and signing for contributions."""
from .. import db
from ..models import ContributionVersion, utcnow
from ..security import crypto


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
    }


def sign_version(version):
    version.signature = crypto.sign_record(version_record(version))


def verify_version(version):
    return crypto.verify_record(version_record(version), version.signature)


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
