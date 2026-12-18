"""Secure Group Project Contribution Tracker."""
import os
from flask_wtf.csrf import CSRFProtect
from flask import Flask, render_template_string
from flask_login import LoginManager
from flask_sqlalchemy import SQLAlchemy

from .config import Config, check_config

db = SQLAlchemy()
login_manager = LoginManager()
csrf = CSRFProtect()

def create_app(config_class=Config):
    app = Flask(__name__, instance_relative_config=True)
    app.config.from_object(config_class)
    check_config(app.config)

    os.makedirs(app.instance_path, exist_ok=True)
    os.makedirs(app.config["UPLOAD_FOLDER"], exist_ok=True)

    db.init_app(app)
    login_manager.init_app(app)
    login_manager.login_view = "auth.login"
    csrf.init_app(app)
    from . import models  # noqa: F401  (registers the tables)
    from .auth import bp as auth_bp

    app.register_blueprint(auth_bp)

    from . import cli

    cli.register(app)

    @app.get("/")
    def index():
        # Placeholder home page until the dashboard is merged.
        return render_template_string(
            """<!doctype html><title>Contribution Tracker</title>
            {% for m in get_flashed_messages() %}<p>{{ m }}</p>{% endfor %}
            {% if current_user.is_authenticated %}
              <p>Logged in as {{ current_user.username }}.</p>
              <form method="post" action="{{ url_for('auth.logout') }}">
              <input type="hidden" name="csrf_token" value="{{ csrf_token() }}">
              <button>Log out</button>
              </form>
            {% else %}
              <p><a href="{{ url_for('auth.login') }}">Log in</a> or
              <a href="{{ url_for('auth.register') }}">register</a>.</p>
            {% endif %}"""
        )

    return app
