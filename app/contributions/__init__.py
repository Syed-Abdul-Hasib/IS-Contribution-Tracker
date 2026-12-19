from flask import Blueprint

# Every URL here starts with the group, so the access checks can read group_id.
bp = Blueprint("contributions", __name__, url_prefix="/groups/<int:group_id>")

from . import routes  # noqa: E402,F401
