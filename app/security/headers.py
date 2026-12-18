"""Security headers for HTTP responses."""

from flask import request
from flask_login import current_user


def register_security_headers(app):

    @app.after_request
    def add_security_headers(response):

        # Prevent browsers from caching authenticated pages.
        if current_user.is_authenticated:
            response.headers["Cache-Control"] = "no-store"

        # Prevent loading resources from untrusted sources.
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self'; "
            "img-src 'self' data:; "
            "form-action 'self'; "
            "frame-ancestors 'none'; "
            "base-uri 'self'; "
            "object-src 'none'"
        )

        # Prevent the website from being embedded in frames.
        response.headers["X-Frame-Options"] = "DENY"

        # Prevent MIME-type sniffing.
        response.headers["X-Content-Type-Options"] = "nosniff"

        return response