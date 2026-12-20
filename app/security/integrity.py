"""Check every signed record, and compare the data with the audit log.

Used by `flask verify-data`. The pages check the records they show; this checks
all of them at once, including rows that were deleted and so are shown nowhere.
"""
from .. import db
from ..models import Contribution, Membership, Task
from .signing import verify_membership, verify_task


def check_all():
    """Return a list of problems, one line each. An empty list means all is well."""
    # Imported here: contributions.service imports from this package.
    from ..contributions.service import logged_versions, missing_versions, verify_version

    problems = []

    for task in db.session.execute(db.select(Task).order_by(Task.id)).scalars():
        if not verify_task(task):
            problems.append(f"task {task.id}: signature failed (changed outside the app)")

    for membership in db.session.execute(db.select(Membership).order_by(Membership.id)).scalars():
        if not verify_membership(membership):
            problems.append(
                f"membership {membership.id}: signature failed (role or group changed outside the app)"
            )

    logged = logged_versions()
    contributions = db.session.execute(db.select(Contribution).order_by(Contribution.id)).scalars().all()
    existing = {contribution.id for contribution in contributions}

    for contribution_id in sorted({cid for (cid, _) in logged} - existing):
        problems.append(
            f"contribution {contribution_id}: missing (the log says it was saved, it was deleted)"
        )

    for contribution in contributions:
        for version in contribution.versions:
            if not verify_version(version):
                problems.append(
                    f"contribution {contribution.id} version {version.number}: signature failed"
                )
        for number in missing_versions(contribution, logged):
            problems.append(f"contribution {contribution.id} version {number}: missing (deleted)")

    return problems
