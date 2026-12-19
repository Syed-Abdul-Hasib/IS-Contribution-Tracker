
"""Register, log in and log out."""

import re
from datetime import timedelta
from urllib.parse import urlsplit

import bcrypt
from flask import abort, current_app, flash, redirect, render_template, request, session, url_for
from flask_login import (
    current_user,
    login_required,
    login_user,
    logout_user,
)

from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

from .. import db, login_manager
from ..models import User, utcnow
from ..forms import LoginForm, RegistrationForm
from ..security.audit import log_event
from . import bp


USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,40}$")
MIN_PASSWORD = 8
MAX_PASSWORD_BYTES = 72

# One message for every failure (wrong password, unknown user, locked account),
# so an attacker cannot learn which usernames exist or which are locked.
LOGIN_FAILED = "Invalid username or password, or the account is temporarily locked."


def _on_rate_limit(limit):
    log_event("rate_limited", details=f"{request.method} {request.path} ({limit.limit})")


limiter = Limiter(key_func=get_remote_address, on_breach=_on_rate_limit)


@bp.record_once
def _setup(state):
    """Runs once when the blueprint is registered, so create_app() stays unchanged."""
    limiter.init_app(state.app)
    login_manager.unauthorized_handler(_unauthorized)


# Used when a username does not exist to reduce timing differences.
_DUMMY_HASH = bcrypt.hashpw(
    b"dummy-password",
    bcrypt.gensalt()
).decode()


def _safe_next(target):
    """Only allow redirects to a path on this site."""
    if not target:
        return None

    parts = urlsplit(target)

    if (
        parts.scheme
        or parts.netloc
        or not target.startswith("/")
        or target.startswith("//")
    ):
        return None

    if "\\" in target:
        return None

    return target


def _registration_error(username, password):
    """Validate registration data."""

    if not USERNAME_RE.match(username):
        return "Username must be 3 to 40 letters, numbers, dots, dashes or underscores."

    if len(password) < MIN_PASSWORD:
        return f"Password must be at least {MIN_PASSWORD} characters."

    if len(password.encode()) > MAX_PASSWORD_BYTES:
        return f"Password must be at most {MAX_PASSWORD_BYTES} bytes."

    if User.query.filter_by(username=username).first():
        return "That username is taken."

    return None


def _unauthorized():
    """Anonymous request to a protected page.

    Page loads (GET) are sent to the login page. Anything else (POST, etc.)
    gets 401 and is logged, because a browser user never does that by accident.
    """
    if request.method in ("GET", "HEAD"):
        target = request.full_path.rstrip("?")
        return redirect(url_for("auth.login", next=target))
    log_event("unauthenticated_request", details=f"{request.method} {request.path}")
    abort(401)


@bp.app_errorhandler(401)
def unauthorized_page(error):
    return render_template("errors/401.html"), 401


@bp.app_errorhandler(429)
def too_many_requests(error):
    return render_template("errors/429.html"), 429


def _lock_seconds(failures):
    """How long to lock after this many failures (0 below the threshold)."""
    config = current_app.config
    over = failures - config["LOCKOUT_THRESHOLD"]
    if over < 0:
        return 0
    return min(config["LOCKOUT_BASE_SECONDS"] * 2**over, config["LOCKOUT_MAX_SECONDS"])


def _is_locked(user):
    return user.locked_until is not None and user.locked_until > utcnow()


def _record_failure(user):
    """Count a wrong password and lock the account if needed."""
    user.failed_logins += 1
    seconds = _lock_seconds(user.failed_logins)
    if seconds:
        user.locked_until = utcnow() + timedelta(seconds=seconds)
    db.session.commit()
    return seconds


@bp.route("/register", methods=["GET", "POST"])
def register():

    if current_user.is_authenticated:
        return redirect(url_for("index"))

    form = RegistrationForm()

    if form.validate_on_submit():

        username = form.username.data.strip()
        password = form.password.data

        error = _registration_error(username, password)

        if error:
            flash(error, "error")
            return render_template(
                "auth/register.html",
                form=form
            ), 400

        user = User(username=username)
        user.set_password(password)

        db.session.add(user)
        db.session.commit()
        log_event("register", details="new account", user_id=user.id)

        flash("Account created. Please log in.", "success")

        return redirect(url_for("auth.login"))

    return render_template("auth/register.html", form=form), (
        400 if request.method == "POST" else 200
    )


def _login_failed(form):
    flash(LOGIN_FAILED, "error")
    return render_template("auth/login.html", form=form), 401


@bp.route("/login", methods=["GET", "POST"])
@limiter.limit(lambda: current_app.config["LOGIN_RATE_LIMIT"], methods=["POST"])
def login():

    if current_user.is_authenticated:
        return redirect(url_for("index"))

    form = LoginForm()

    if form.validate_on_submit():

        username = form.username.data.strip()
        password = form.password.data

        user = User.query.filter_by(username=username).first()

        if user is None:
            # Same work as a real check, so timing does not reveal the username.
            bcrypt.checkpw(password.encode()[:MAX_PASSWORD_BYTES], _DUMMY_HASH.encode())
            log_event("login_failed", details=f"unknown username {username[:40]!r}")
            return _login_failed(form)

        if _is_locked(user):
            # Do not check the password and do not count this attempt, so an
            # attacker cannot keep someone else's account locked forever.
            bcrypt.checkpw(password.encode()[:MAX_PASSWORD_BYTES], _DUMMY_HASH.encode())
            log_event("login_blocked", details="account locked", user_id=user.id)
            return _login_failed(form)

        if not user.check_password(password):
            seconds = _record_failure(user)
            log_event("login_failed", details="wrong password", user_id=user.id)
            if seconds:
                log_event(
                    "account_locked",
                    details=f"{user.failed_logins} failures, locked for {seconds}s",
                    user_id=user.id,
                )
            return _login_failed(form)

        user.failed_logins = 0
        user.locked_until = None
        db.session.commit()

        session.clear()  # new session after login: no session fixation
        login_user(user)
        session.permanent = True  # gives it the 30-minute idle timeout
        log_event("login", user_id=user.id)

        return redirect(
            _safe_next(request.args.get("next"))
            or url_for("index")
        )

    return render_template("auth/login.html", form=form), (
        400 if request.method == "POST" else 200
    )


@bp.post("/logout")
@login_required
def logout():

    log_event("logout", user_id=current_user.id)
    logout_user()
    session.clear()

    flash("You have been logged out.", "success")

    return redirect(url_for("auth.login"))
