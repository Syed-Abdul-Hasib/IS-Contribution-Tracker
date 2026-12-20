
"""Log work on a task, view it, edit it and download its evidence."""

import io
import re

from flask import (
    abort,
    flash,
    g,
    redirect,
    render_template,
    request,
    send_file,
    url_for,
)
from flask_login import current_user
from sqlalchemy.exc import IntegrityError

from .. import db
from ..models import ActivityLog, Contribution, User
from ..security.audit import log_event
from ..security.guard import (
    get_contribution,
    get_task,
    group_member_required,
    not_found,
    owner_required,
    role_required,
)
from . import bp
from .forms import ContributionForm
from .service import (
    UploadError,
    get_evidence,
    new_version,
    open_evidence,
    read_note,
    read_upload,
    remove_files,
    sign_version,
    store_evidence,
    verify_version,
)


@bp.route("/tasks/<int:task_id>/contribute", methods=["GET", "POST"])
@role_required("leader", "member")
def new(group_id, task_id):
    task = get_task(group_id, task_id)

    if task is None:
        not_found(group_id)

    form = ContributionForm()

    if form.validate_on_submit():
        try:
            upload = read_upload(form.evidence.data) if form.evidence.data else None
        except UploadError as error:
            form.evidence.errors.append(str(error))
            return render_template(
                "contributions/form.html",
                form=form,
                task=task,
                heading="Log your work",
            ), 400

        written = []

        try:
            contribution = Contribution(
                task_id=task.id,
                user_id=current_user.id,
            )

            db.session.add(contribution)
            db.session.flush()

            version = new_version(
                contribution,
                form.summary.data.strip(),
                form.note.data,
            )

            if upload:
                written.append(store_evidence(version, *upload))

            sign_version(version)
            db.session.commit()

        except Exception:
            db.session.rollback()
            remove_files(written)
            raise

        log_event(
            "contribution_created",
            details=f"contribution {contribution.id} on task {task.id}",
            user_id=current_user.id,
            group_id=group_id,
        )

        flash("Your work has been saved.", "success")

        return redirect(
            url_for(
                "contributions.view",
                group_id=group_id,
                contribution_id=contribution.id,
            )
        )

    status = 400 if request.method == "POST" else 200

    return render_template(
        "contributions/form.html",
        form=form,
        task=task,
        heading="Log your work",
    ), status


@bp.get("/contributions/<int:contribution_id>")
@group_member_required
def view(group_id, contribution_id):
    contribution = get_contribution(group_id, contribution_id)

    if contribution is None:
        not_found(group_id)

    is_owner = contribution.user_id == current_user.id

    # Find audit events belonging to this exact contribution.
    events = db.session.execute(
        db.select(ActivityLog)
        .where(
            ActivityLog.group_id == group_id,
            ActivityLog.action.in_([
                "contribution_created",
                "contribution_edited",
            ]),
            ActivityLog.details.contains(
                f"contribution {contribution.id} "
            ),
        )
        .order_by(ActivityLog.timestamp)
    ).scalars().all()

    # Match each version with the user and timestamp from the audit log.
    history = {}

    for event in events:
        if event.action == "contribution_created":
            number = 1
        else:
            match = re.search(
                r"contribution \d+ version (\d+)",
                event.details,
            )

            if not match:
                continue

            number = int(match.group(1))

        editor = db.session.get(User, event.user_id)

        history[number] = {
            "editor": editor.username if editor else "Unknown user",
            "timestamp": event.timestamp,
        }

    versions = [
        {
            "version": version,
            "valid": verify_version(version),
            "note": read_note(version) if is_owner else None,
            "history": history.get(version.number),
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


@bp.route(
    "/contributions/<int:contribution_id>/edit",
    methods=["GET", "POST"],
)
@owner_required(get_contribution, "contribution_id")
def edit(group_id, contribution_id):
    """Save the edit as a new version. Old versions are never changed."""

    contribution = g.object

    back = url_for(
        "contributions.view",
        group_id=group_id,
        contribution_id=contribution.id,
    )

    if g.membership.role == "instructor":
        abort(403)

    # Check the history first: never build on a record changed outside the app.
    if not all(verify_version(version) for version in contribution.versions):
        log_event(
            "tamper_detected",
            details=f"contribution {contribution.id} failed its HMAC check on edit",
            user_id=current_user.id,
            group_id=group_id,
        )

        flash(
            "This contribution failed its integrity check, so it cannot be edited. "
            "The problem has been logged.",
            "error",
        )

        return redirect(back)

    if not contribution.versions:
        abort(404)

    latest = contribution.versions[-1]
    form = ContributionForm()

    if request.method == "GET":
        form.summary.data = latest.summary
        form.note.data = read_note(latest) or ""

    if form.validate_on_submit():
        try:
            upload = read_upload(form.evidence.data) if form.evidence.data else None
        except UploadError as error:
            form.evidence.errors.append(str(error))
            return render_template(
                "contributions/form.html",
                form=form,
                task=contribution.task,
                heading="Edit your work",
            ), 400

        # Saving without changes would only add a copy to the history.
        if (
            upload is None
            and form.summary.data.strip() == latest.summary
            and (form.note.data or "") == (read_note(latest) or "")
        ):
            flash("Nothing changed, so no new version was saved.", "info")
            return redirect(back)

        written = []

        try:
            version = new_version(
                contribution,
                form.summary.data.strip(),
                form.note.data,
            )

            if upload:
                written.append(store_evidence(version, *upload))

            sign_version(version)
            db.session.commit()

        except IntegrityError:
            db.session.rollback()
            remove_files(written)
            flash(
                "Someone saved at the same time. Please try again.",
                "error",
            )
            return redirect(back)

        except Exception:
            db.session.rollback()
            remove_files(written)
            raise

        log_event(
            "contribution_edited",
            details=f"contribution {contribution.id} version {version.number}",
            user_id=current_user.id,
            group_id=group_id,
        )

        flash(
            f"Saved as version {version.number}. Earlier versions are kept.",
            "success",
        )

        return redirect(back)

    status = 400 if request.method == "POST" else 200

    return render_template(
        "contributions/form.html",
        form=form,
        task=contribution.task,
        heading="Edit your work",
    ), status


@bp.get("/evidence/<int:file_id>")
@group_member_required
def download(group_id, file_id):
    """Send a file only to group members, and only if it is unchanged."""

    evidence = get_evidence(group_id, file_id)

    if evidence is None:
        not_found(group_id)

    contribution = evidence.version.contribution
    data = open_evidence(evidence)

    if data is None:
        log_event(
            "tamper_detected",
            details=f"evidence file {evidence.id} failed its integrity check",
            user_id=current_user.id,
            group_id=group_id,
        )

        flash(
            "This file failed its integrity check, so it was not sent. "
            "The problem has been logged.",
            "error",
        )

        return redirect(
            url_for(
                "contributions.view",
                group_id=group_id,
                contribution_id=contribution.id,
            )
        )

    log_event(
        "evidence_downloaded",
        details=f"evidence file {evidence.id}",
        user_id=current_user.id,
        group_id=group_id,
    )

    return send_file(
        io.BytesIO(data),
        mimetype=evidence.mime_type,
        as_attachment=True,
        download_name=evidence.original_name,
        max_age=0,
    )
