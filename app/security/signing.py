"""HMAC signatures for tasks and memberships (finding F3).

The app signs a row whenever it inserts or updates it through the ORM, and
checks the signature before it trusts the row. Someone who edits the database
file directly (raw SQL) cannot produce a valid signature without HMAC_KEY.

Not covered: a row that is deleted outright (same limit as F4).
"""
from sqlalchemy import event, update
from sqlalchemy.orm.attributes import set_committed_value

from ..models import Membership, Task
from . import crypto


def task_record(task):
    return {
        "type": "task",  # a task signature can never pass as a membership one
        "id": task.id,
        "group_id": task.group_id,
        "title": task.title,
        "description": task.description,
        "points": task.points,
        "deadline": task.deadline,
        "status": task.status,
        "assigned_to": task.assigned_to,
        "created_by": task.created_by,
        "created_at": task.created_at,
    }


def membership_record(membership):
    return {
        "type": "membership",
        "id": membership.id,
        "user_id": membership.user_id,
        "group_id": membership.group_id,
        "role": membership.role,
        "joined_at": membership.joined_at,
    }


def verify_task(task):
    return crypto.verify_record(task_record(task), task.signature)


def verify_membership(membership):
    return crypto.verify_record(membership_record(membership), membership.signature)


def _sign_after_write(model, record_of):
    """Sign right after the row is written (the id and defaults exist by then)."""

    def handler(mapper, connection, target):
        signature = crypto.sign_record(record_of(target))
        connection.execute(
            update(model.__table__)
            .where(model.__table__.c.id == target.id)
            .values(signature=signature)
        )
        set_committed_value(target, "signature", signature)

    event.listen(model, "after_insert", handler)
    event.listen(model, "after_update", handler)


_sign_after_write(Task, task_record)
_sign_after_write(Membership, membership_record)
