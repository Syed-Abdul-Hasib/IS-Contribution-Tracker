
"""Routes for creating and joining groups."""

import secrets

from flask import abort, flash, g, redirect, render_template, url_for
from flask_login import current_user, login_required
from sqlalchemy.exc import IntegrityError

from .. import db
from ..models import Group, Membership, Task
from ..security.audit import log_event
from ..security.guard import _deny, get_task, group_member_required, not_found, role_required
from ..security.signing import verify_membership, verify_task
from . import bp
from .forms import AssignTaskForm, CreateGroupForm, JoinGroupForm, TaskStatusForm

@bp.route("/create", methods=["GET", "POST"])
@login_required
def create():
    form = CreateGroupForm()

    if form.validate_on_submit():
        name = form.name.data.strip()

        if not name:
            flash("Group name cannot be empty.", "error")
            return render_template("groups/create.html", form=form)

        # Generate a unique invite code.
        while True:
            invite_code = secrets.token_urlsafe(12)
            existing = db.session.execute(
                db.select(Group).filter_by(invite_code=invite_code)
            ).scalar_one_or_none()

            if existing is None:
                break

        # Create the group.
        group = Group(
            name=name,
            invite_code=invite_code,
            created_by=current_user.id,
        )
        db.session.add(group)

        # Get the new group's ID before creating its membership.
        db.session.flush()

        # The creator automatically becomes the group leader.
        membership = Membership(
            user_id=current_user.id,
            group_id=group.id,
            role="leader",
        )
        db.session.add(membership)

        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("Could not create the group. Please try again.", "error")
            return render_template("groups/create.html", form=form)

        # Record the action after the group has been saved.
        log_event(
            "group_created",
            details=f"Created group {group.id}",
            user_id=current_user.id,
            group_id=group.id,
        )

        flash(
            f"Group created! Invite code: {invite_code}",
            "success",
        )
        return redirect(url_for("index"))

    return render_template("groups/create.html", form=form)


@bp.route("/join", methods=["GET", "POST"])
@login_required
def join():
    form = JoinGroupForm()

    if form.validate_on_submit():
        invite_code = form.invite_code.data.strip()

        group = db.session.execute(
            db.select(Group).filter_by(invite_code=invite_code)
        ).scalar_one_or_none()

        if group is None:
            flash("Invalid invite code.", "error")
            return render_template("groups/join.html", form=form)

        # Prevent the same user from joining twice.
        existing_membership = db.session.execute(
            db.select(Membership).filter_by(
                user_id=current_user.id,
                group_id=group.id,
            )
        ).scalar_one_or_none()

        if existing_membership is not None:
            flash("You are already a member of this group.", "error")
            return render_template("groups/join.html", form=form)

        membership = Membership(
            user_id=current_user.id,
            group_id=group.id,
            role="member",
        )
        db.session.add(membership)

        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("Could not join the group. Please try again.", "error")
            return render_template("groups/join.html", form=form)

        log_event(
            "group_joined",
            details=f"Joined group {group.id}",
            user_id=current_user.id,
            group_id=group.id,
        )

        flash(f"You joined {group.name} successfully!", "success")
        return redirect(url_for("index"))

    return render_template("groups/join.html", form=form)
@bp.get("/<int:group_id>")
@group_member_required
def detail(group_id):
    group = db.session.get(Group, group_id)

    if group is None:
        abort(404)

    # Rows whose signature fails were changed outside the app: flag them.
    bad_tasks = {t.id for t in group.tasks if not verify_task(t)}
    bad_members = {m.id for m in group.memberships if not verify_membership(m)}

    return render_template(
        "groups/detail.html",
        group=group,
        membership=g.membership,
        bad_tasks=bad_tasks,
        bad_members=bad_members,
    )

@bp.route("/<int:group_id>/tasks/assign", methods=["GET", "POST"])
@role_required("leader")
def assign_task(group_id):
    group = db.session.get(Group, group_id)

    if group is None:
        abort(404)

    form = AssignTaskForm()

    # Only allow assignment to actual group members.
    eligible_members = [
        membership
        for membership in group.memberships
        if membership.role in ("leader", "member")
    ]

    form.assigned_to.choices = [
        (membership.user.id, membership.user.username)
        for membership in eligible_members
    ]

    if form.validate_on_submit():
        # Check that the selected user belongs to this group.
        member_ids = {membership.user.id for membership in eligible_members}

        if form.assigned_to.data not in member_ids:
            abort(403)

        task = Task(
            group_id=group.id,
            title=form.title.data.strip(),
            description=form.description.data or "",
            points=form.points.data,
            deadline=form.deadline.data,
            assigned_to=form.assigned_to.data,
            created_by=current_user.id,
        )

        db.session.add(task)

        try:
            db.session.commit()
        except IntegrityError:
            db.session.rollback()
            flash("Could not assign the task. Please try again.", "error")
            return render_template(
                "groups/assign_task.html",
                form=form,
                group=group,
            )

        log_event(
            "task_assigned",
            details=f"Task {task.id} created in group {group.id}",
            user_id=current_user.id,
            group_id=group.id,
        )

        flash("Task assigned successfully!", "success")
        return redirect(url_for("groups.detail", group_id=group.id))

    return render_template(
        "groups/assign_task.html",
        form=form,
        group=group,
    )


@bp.post("/<int:group_id>/tasks/<int:task_id>/status")
@role_required("leader", "member")
def task_status(group_id, task_id):
    """Move a task along. The assignee may start it; only the leader verifies it.

    Points only count in the report once the leader has marked the task done,
    so a member cannot award themselves points.
    """
    task = get_task(group_id, task_id)  # also checks the task's signature

    if task is None:
        not_found(group_id)

    if g.membership.role != "leader" and task.assigned_to != current_user.id:
        _deny("access_denied_owner", group_id)

    form = TaskStatusForm()

    if not form.validate_on_submit():
        abort(400)

    # Marking done (or undoing it) is the leader's check, as in the proposal.
    if "done" in (form.status.data, task.status) and g.membership.role != "leader":
        _deny("access_denied_role", group_id)

    if form.status.data != task.status:
        old = task.status
        task.status = form.status.data
        db.session.commit()  # the task is signed again on update

        log_event(
            "task_status_changed",
            details=f"task {task.id} {old} -> {task.status}",
            user_id=current_user.id,
            group_id=group_id,
        )
        flash(f"\"{task.title}\" is now {task.status.replace('_', ' ')}.", "success")

    return redirect(url_for("groups.detail", group_id=group_id))
