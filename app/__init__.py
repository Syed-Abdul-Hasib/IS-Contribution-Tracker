
"""Secure Group Project Contribution Tracker."""

import os

from flask_wtf.csrf import CSRFProtect
from flask import Flask, render_template
from flask_login import LoginManager, login_required, current_user
from flask_sqlalchemy import SQLAlchemy

from .config import Config, check_config
from .security.headers import register_security_headers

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
    register_security_headers(app)

    from .security.converters import register_converters
    register_converters(app)

    from . import models
    from .models import Membership, Task

    from .auth import bp as auth_bp
    app.register_blueprint(auth_bp)

    from .contributions import bp as contributions_bp
    app.register_blueprint(contributions_bp)

    from .groups import bp as groups_bp
    app.register_blueprint(groups_bp)

    from .reports import bp as reports_bp
    app.register_blueprint(reports_bp)

    from . import cli
    cli.register(app)

    @app.get("/")
    @login_required
    def index():
        memberships = db.session.execute(
            db.select(Membership).filter_by(user_id=current_user.id)
        ).scalars().all()

        groups = [membership.group for membership in memberships]

        tasks = db.session.execute(
            db.select(Task).filter_by(assigned_to=current_user.id)
        ).scalars().all()

        return render_template(
            "dashboard.html",
            groups=groups,
            memberships=memberships,
            tasks=tasks,
        )

    @app.errorhandler(400)
    def bad_request(error):
        return render_template("errors/400.html"), 400

    @app.errorhandler(403)
    def forbidden(error):
        return render_template("errors/403.html"), 403

    @app.errorhandler(404)
    def not_found(error):
        return render_template("errors/404.html"), 404

    @app.errorhandler(413)
    def too_large(error):
        # The request body was over MAX_CONTENT_LENGTH and was never read.
        return render_template("errors/413.html"), 413

    @app.errorhandler(500)
    def internal_error(error):
        db.session.rollback()
        return render_template("errors/500.html"), 500

    return app
