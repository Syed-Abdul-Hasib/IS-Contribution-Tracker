from flask import Blueprint

bp = Blueprint("reports", __name__, url_prefix="/groups/<int:group_id>/reports")

from . import routes  # noqa: E402,F401