
"""Group contribution report with HMAC integrity checks."""

from flask import abort, render_template

from .. import db
from ..models import Group, Contribution, Task
from ..security.guard import group_member_required
from ..contributions.service import verify_version
from . import bp


@bp.get("/")
@group_member_required
def index(group_id):
    group = db.session.get(Group, group_id)

    if group is None:
        abort(404)

    report = {}

    for membership in group.memberships:
        user = membership.user

        report[user.id] = {
            "user": user,
            "tasks": [],
            "points": 0,
            "contributions": 0,
            "valid": True,
            "invalid_versions": [],
        }

    tasks = db.session.execute(
        db.select(Task).filter_by(group_id=group_id)
    ).scalars().all()

    for task in tasks:
        if task.assigned_to in report:
            report[task.assigned_to]["tasks"].append(task)
            if task.status == "done":
                report[task.assigned_to]["points"] += task.points or 0

    contributions = (
        db.session.execute(
            db.select(Contribution)
            .join(Task, Contribution.task_id == Task.id)
            .where(Task.group_id == group_id)
        )
        .scalars()
        .all()
    )

    for contribution in contributions:
        user_report = report.get(contribution.user_id)

        if user_report is None:
            continue

        user_report["contributions"] += 1

        if not contribution.versions:
            user_report["valid"] = False
            user_report["invalid_versions"].append(
                f"Contribution #{contribution.id} has no signed versions"
            )
            continue

        for version in contribution.versions:
            if not verify_version(version):
                user_report["valid"] = False
                user_report["invalid_versions"].append(
                    f"Contribution #{contribution.id}, version #{version.number}"
                )

    return render_template(
        "reports/index.html",
        group=group,
        report=report.values(),
    )
