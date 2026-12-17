"""Register, log in and log out."""
import re
from urllib.parse import urlsplit

import bcrypt
from flask import flash, redirect, render_template_string, request, session, url_for
from flask_login import current_user, login_required, login_user, logout_user

from .. import db
from ..models import User
from . import bp

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,40}$")
MIN_PASSWORD = 8
MAX_PASSWORD_BYTES = 72  # bcrypt only uses the first 72 bytes
LOGIN_FAILED = "Invalid username or password."

# Checked when the username does not exist, so a wrong username takes as long
# as a wrong password and the response time does not reveal which usernames exist.
_DUMMY_HASH = bcrypt.hashpw(b"dummy-password", bcrypt.gensalt()).decode()

# Bare-bones page until the real templates (base.html, auth/*.html) are merged.
_FORM_PAGE = """<!doctype html>
<title>{{ title }}</title>
<h1>{{ title }}</h1>
{% for message in get_flashed_messages() %}<p>{{ message }}</p>{% endfor %}
<form method="post">
  <label>Username <input name="username" value="{{ username }}" required></label><br>
  <label>Password <input name="password" type="password" required></label><br>
  <button>{{ title }}</button>
</form>
<p><a href="{{ url_for('auth.login') }}">Log in</a> · <a href="{{ url_for('auth.register') }}">Register</a></p>
"""


def _page(title, username="", status=200):
    return render_template_string(_FORM_PAGE, title=title, username=username), status


def _safe_next(target):
    """Only allow redirects to a path on this site, never to another host."""
    if not target:
        return None
    parts = urlsplit(target)
    if parts.scheme or parts.netloc or not target.startswith("/") or target.startswith("//"):
        return None
    if "\\" in target:
        return None
    return target


def _registration_error(username, password):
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
    if request.method == "GET":
        return _page("Register")

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    error = _registration_error(username, password)
    if error:
        flash(error)
        return _page("Register", username, 400)

    user = User(username=username)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()
    flash("Account created. Please log in.")
    return redirect(url_for("auth.login"))


@bp.route("/login", methods=["GET", "POST"])
def login():
    if current_user.is_authenticated:
        return redirect(url_for("index"))
    if request.method == "GET":
        return _page("Log in")

    username = request.form.get("username", "").strip()
    password = request.form.get("password", "")
    user = User.query.filter_by(username=username).first()

    if user is None:
        bcrypt.checkpw(password.encode()[:MAX_PASSWORD_BYTES], _DUMMY_HASH.encode())
        valid = False
    else:
        valid = user.check_password(password)

    if not valid:
        flash(LOGIN_FAILED)
        return _page("Log in", username, 401)

    session.clear()  # drop anything set before login
    login_user(user)
    return redirect(_safe_next(request.args.get("next")) or url_for("index"))


@bp.post("/logout")
@login_required
def logout():
    logout_user()
    session.clear()
    flash("You have been logged out.")
    return redirect(url_for("auth.login"))
