"""Secure Group Project Contribution Tracker."""
import os
from flask_wtf.csrf import CSRFProtect
from flask import Flask, render_template
from flask_login import LoginManager, login_required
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
    @login_required
    def index():
      return render_template("dashboard.html")
    return app 