
"""Register, log in and log out."""

import re
from urllib.parse import urlsplit

import bcrypt
from flask import flash, redirect, render_template, request, session, url_for
from flask_login import (
    current_user,
    login_required,
    login_user,
    logout_user,
)

from .. import db
from ..models import User
from ..forms import LoginForm, RegistrationForm
from . import bp


USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,40}$")
MIN_PASSWORD = 8
MAX_PASSWORD_BYTES = 72

LOGIN_FAILED = "Invalid username or password."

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

        flash("Account created. Please log in.", "success")

        return redirect(url_for("auth.login"))

    return render_template("auth/register.html", form=form), (
        400 if request.method == "POST" else 200
    )


@bp.route("/login", methods=["GET", "POST"])
def login():

    if current_user.is_authenticated:
        return redirect(url_for("index"))

    form = LoginForm()

    if form.validate_on_submit():

        username = form.username.data.strip()
        password = form.password.data

        user = User.query.filter_by(username=username).first()

        if user is None:
            bcrypt.checkpw(
                password.encode()[:MAX_PASSWORD_BYTES],
                _DUMMY_HASH.encode()
            )
            valid = False

        else:
            valid = user.check_password(password)

        if not valid:
            flash(LOGIN_FAILED, "error")
            return render_template(
                "auth/login.html",
                form=form
            ), 401

        session.clear()
        login_user(user)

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

    logout_user()
    session.clear()

    flash("You have been logged out.", "success")

    return redirect(url_for("auth.login"))
