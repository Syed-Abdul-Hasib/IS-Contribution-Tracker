
"""Routes for creating and joining groups."""

import secrets

from flask import flash, redirect, render_template, url_for
from flask_login import current_user, login_required
from sqlalchemy.exc import IntegrityError

from .. import db
from ..models import Group, Membership
from ..security.audit import log_event
from . import bp
from .forms import CreateGroupForm, JoinGroupForm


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
