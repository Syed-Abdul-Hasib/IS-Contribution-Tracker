"""Log work on a task and view it."""
from flask import abort, flash, redirect, render_template, request, url_for
from flask_login import current_user

from .. import db
from ..models import Contribution
from ..security.audit import log_event
from ..security.guard import get_contribution, get_task, group_member_required, role_required
from . import bp
from .forms import ContributionForm
from .service import new_version, read_note, sign_version, verify_version


@bp.route("/tasks/<int:task_id>/contribute", methods=["GET", "POST"])
@role_required("leader", "member")  # instructors only read
def new(group_id, task_id):
    task = get_task(group_id, task_id)
    if task is None:
        abort(404)

    form = ContributionForm()
    if form.validate_on_submit():
        contribution = Contribution(task_id=task.id, user_id=current_user.id)
        db.session.add(contribution)
        db.session.flush()  # gives the contribution its id
        version = new_version(contribution, form.summary.data.strip(), form.note.data)
        sign_version(version)
        db.session.commit()

        log_event(
            "contribution_created",
            details=f"contribution {contribution.id} on task {task.id}",
            user_id=current_user.id,
            group_id=group_id,
        )
        flash("Your work has been saved.", "success")
        return redirect(
            url_for("contributions.view", group_id=group_id, contribution_id=contribution.id)
        )

    status = 400 if request.method == "POST" else 200
    return render_template(
        "contributions/form.html", form=form, task=task, heading="Log your work"
    ), status


@bp.get("/contributions/<int:contribution_id>")
@group_member_required
def view(group_id, contribution_id):
    contribution = get_contribution(group_id, contribution_id)
    if contribution is None:
        abort(404)

    is_owner = contribution.user_id == current_user.id
    versions = [
        {
            "version": version,
            "valid": verify_version(version),
            # Private notes are shown to their author only.
            "note": read_note(version) if is_owner else None,
        }
        for version in reversed(contribution.versions)
    ]
    return render_template(
        "contributions/view.html",
        contribution=contribution,
        versions=versions,
        is_owner=is_owner,
        group_id=group_id,
    )
