"""Tamper-evident audit log.

Every row of activity_log stores the hash of the row before it
(crypto.next_hash), so changing or deleting an old row breaks the chain.
On SQLite the table is also made append-only with triggers, and a unique
index on prev_hash makes it impossible for two rows to follow the same row.

Call log_event() AFTER committing your own changes. It commits by itself.
"""
from flask import current_app, has_request_context, request
from sqlalchemy import DDL, event
from sqlalchemy.exc import IntegrityError

from .. import db
from ..models import ActivityLog, utcnow
from . import crypto

MAX_DETAILS = 500  # characters kept per entry
MAX_RETRIES = 5  # when two requests race to add the next row


# --------------------------------------------------------------------------
# Append-only protection (created every time the table is created)
# --------------------------------------------------------------------------
_TRIGGERS = (
    DDL(
        "CREATE TRIGGER IF NOT EXISTS activity_log_no_update "
        "BEFORE UPDATE ON activity_log "
        "BEGIN SELECT RAISE(ABORT, 'activity_log is append-only'); END"
    ),
    DDL(
        "CREATE TRIGGER IF NOT EXISTS activity_log_no_delete "
        "BEFORE DELETE ON activity_log "
        "BEGIN SELECT RAISE(ABORT, 'activity_log is append-only'); END"
    ),
    # Two rows may never claim the same predecessor: a forked chain is refused.
    DDL(
        "CREATE UNIQUE INDEX IF NOT EXISTS ix_activity_log_prev_hash "
        "ON activity_log (prev_hash)"
    ),
)

for _ddl in _TRIGGERS:
    # Runs after db.create_all() / flask init-db. SQLite only; other databases
    # would need their own permission setup (REVOKE UPDATE, DELETE).
    event.listen(ActivityLog.__table__, "after_create", _ddl.execute_if(dialect="sqlite"))


# --------------------------------------------------------------------------
# Writing
# --------------------------------------------------------------------------
def _client_ip():
    return request.remote_addr if has_request_context() else None


def log_event(action, details="", user_id=None, group_id=None, ip=None):
    """Append one entry to the activity log. Never raises.

    action    short code, e.g. "login_failed", "access_denied_role"
    details   free text (cut to 500 characters). Never put passwords or
              private notes here.
    user_id   who did it, or None for an unknown person
    group_id  which group it concerns, or None
    ip        defaults to the current request's IP address

    The IP is stored inside `details` so that it is covered by the hash.
    If writing fails the error goes to the application log and the request
    carries on; the caller's own error is never hidden.
    """
    ip = ip or _client_ip()
    text = f"ip={ip or '-'} | {details}"[:MAX_DETAILS]

    for _ in range(MAX_RETRIES):
        try:
            last_hash = db.session.execute(
                db.select(ActivityLog.entry_hash).order_by(ActivityLog.id.desc()).limit(1)
            ).scalar_one_or_none()
            prev_hash = last_hash or crypto.GENESIS_HASH
            timestamp = utcnow()
            entry = ActivityLog(
                timestamp=timestamp,
                user_id=user_id,
                group_id=group_id,
                action=action,
                details=text,
                prev_hash=prev_hash,
                entry_hash=crypto.next_hash(
                    prev_hash, timestamp, user_id, group_id, action, text
                ),
            )
            db.session.add(entry)
            db.session.commit()
            return entry.id
        except IntegrityError:
            # Another request added a row first. Read the new last row and retry.
            db.session.rollback()
        except Exception:
            db.session.rollback()
            current_app.logger.exception("Could not write audit log entry %r", action)
            return None
    current_app.logger.error("Audit log busy; dropped entry %r", action)
    return None


# --------------------------------------------------------------------------
# Checking
# --------------------------------------------------------------------------
def verify_log():
    """Check the whole chain. Returns (ok, first_bad_id, entry_count, head_hash)."""
    rows = db.session.execute(
        db.select(ActivityLog).order_by(ActivityLog.id)
    ).scalars().all()
    ok, bad_id = crypto.verify_chain(rows)
    head = rows[-1].entry_hash if rows else crypto.GENESIS_HASH
    return ok, bad_id, len(rows), head

