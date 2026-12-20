"""Route checks: who are you, which group, which role, which record.

Usage (group_id must be in the URL, e.g. /groups/<int:group_id>/...):

    @bp.post("/groups/<int:group_id>/tasks")
    @role_required("leader")
    def create_task(group_id): ...

    @bp.post("/groups/<int:group_id>/contributions/<int:contribution_id>/edit")
    @owner_required(get_contribution, "contribution_id")
    def edit_contribution(group_id, contribution_id):
        contribution = g.object        # already loaded and checked

The server makes every decision here. Hiding a button is only for usability.
"""
from functools import wraps

from flask import abort, g, request
from flask_login import current_user

from .. import db, login_manager
from ..models import Contribution, Membership, Task
from .audit import log_event
from .signing import verify_membership, verify_task


# --------------------------------------------------------------------------
# Scoped lookups: every query is filtered by group_id
# --------------------------------------------------------------------------
def get_membership(user_id, group_id):
    membership = db.session.execute(
        db.select(Membership).filter_by(user_id=user_id, group_id=group_id)
    ).scalar_one_or_none()
    # A role edited outside the app fails here, before any role decision.
    if membership is not None and not verify_membership(membership):
        _deny("tamper_detected", group_id)
    return membership


def get_task(group_id, task_id):
    """A task, only if it belongs to this group."""
    task = db.session.execute(
        db.select(Task).filter_by(id=task_id, group_id=group_id)
    ).scalar_one_or_none()
    if task is not None and not verify_task(task):
        _deny("tamper_detected", group_id)
    return task


def get_contribution(group_id, contribution_id):
    """A contribution, only if its task belongs to this group."""
    return db.session.execute(
        db.select(Contribution)
        .join(Task, Contribution.task_id == Task.id)
        .where(Contribution.id == contribution_id, Task.group_id == group_id)
    ).scalar_one_or_none()


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------
def _deny(action, group_id=None, status=403):
    """Log the attempt, then stop the request. Generic message, no details."""
    user_id = current_user.id if current_user.is_authenticated else None
    log_event(
        action,
        details=f"{request.method} {request.path}",
        user_id=user_id,
        group_id=group_id,
    )
    abort(status)


def not_found(group_id):
    """Answer 404 for a record that is missing or in another group, and log it.

    Guessing ids leaves a trace this way, the same as a 403 does.
    """
    _deny("access_denied_missing", group_id, status=404)


def _require_login():
    """Returns a redirect response for anonymous users, else None."""
    if not current_user.is_authenticated:
        return login_manager.unauthorized()  # redirects to the login page
    return None


def _group_id_from_url():
    group_id = (request.view_args or {}).get("group_id")
    if group_id is None:
        # A route that forgot group_id in its URL is a programming error.
        # Fail closed instead of skipping the check.
        abort(500)
    return group_id


# --------------------------------------------------------------------------
# Decorators
# --------------------------------------------------------------------------
def group_member_required(view):
    """Logged in AND a member of <group_id>. Sets g.membership."""

    @wraps(view)
    def wrapper(*args, **kwargs):
        redirect = _require_login()
        if redirect is not None:
            return redirect
        group_id = _group_id_from_url()
        membership = get_membership(current_user.id, group_id)
        if membership is None:
            _deny("access_denied_group", group_id)
        g.membership = membership
        return view(*args, **kwargs)

    return wrapper


def role_required(*roles):
    """Logged in, member of <group_id>, AND has one of the given roles."""
    if not roles:
        raise ValueError("role_required needs at least one role.")

    def decorator(view):
        @wraps(view)
        @group_member_required
        def wrapper(*args, **kwargs):
            if g.membership.role not in roles:
                _deny("access_denied_role", g.membership.group_id)
            return view(*args, **kwargs)

        return wrapper

    return decorator


def owner_required(loader, arg_name):
    """Logged in, member of <group_id>, AND the author of the record.

    loader(group_id, record_id) must return the record or None, using a query
    scoped by group_id (get_task and get_contribution above do this).
    arg_name is the URL variable holding the record id.
    The record needs a user_id column. It is stored in g.object.
    A record from another group looks the same as a missing one: 404.
    """

    def decorator(view):
        @wraps(view)
        @group_member_required
        def wrapper(*args, **kwargs):
            group_id = g.membership.group_id
            record = loader(group_id, kwargs[arg_name])
            if record is None:
                _deny("access_denied_missing", group_id, status=404)
            if record.user_id != current_user.id:
                _deny("access_denied_owner", group_id)
            g.object = record
            return view(*args, **kwargs)

        return wrapper

    return decorator
