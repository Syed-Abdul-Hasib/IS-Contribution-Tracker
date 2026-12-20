"""URL converters.

SQLite integers stop at 2**63 - 1. An id like 99999999999999999999 in a URL used to
reach the database and crash the route with a 500. Now it is refused while the URL is
matched, so the visitor gets the normal 404 page and no SQL runs.
"""
from werkzeug.routing import IntegerConverter

MAX_ID = 2**31 - 1  # far more rows than this app will ever have


class SafeIntegerConverter(IntegerConverter):
    """Replaces <int:...>: positive whole numbers up to MAX_ID only."""

    def __init__(self, map, **kwargs):
        kwargs.setdefault("max", MAX_ID)
        super().__init__(map, **kwargs)


def register_converters(app):
    """Call this BEFORE the blueprints are registered."""
    app.url_map.converters["int"] = SafeIntegerConverter
