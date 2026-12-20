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

        # HSTS: once a browser has seen the site over HTTPS, it refuses plain
        # HTTP for a year, so a man in the middle cannot downgrade it.
        # Only sent over HTTPS, as the standard requires (RFC 6797).
        if request.is_secure:
            response.headers["Strict-Transport-Security"] = "max-age=31536000"

        return response