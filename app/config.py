"""App settings. Secrets come from the .env file, never from the code."""
import os
from datetime import timedelta

from dotenv import load_dotenv

BASE_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), os.pardir))
load_dotenv(os.path.join(BASE_DIR, ".env"))

# Keys that must be set in .env before the app will start.
REQUIRED_KEYS = ("SECRET_KEY", "AES_KEY", "HMAC_KEY")
# Keys that are used as raw 32-byte keys, written in .env as 64 hex characters.
HEX_KEYS = ("AES_KEY", "HMAC_KEY")


class Config:
    SECRET_KEY = os.environ.get("SECRET_KEY")
    AES_KEY = os.environ.get("AES_KEY")
    HMAC_KEY = os.environ.get("HMAC_KEY")

    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", "sqlite:///" + os.path.join(BASE_DIR, "instance", "tracker.db")
    )
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    UPLOAD_FOLDER = os.environ.get("UPLOAD_FOLDER", os.path.join(BASE_DIR, "uploads"))
    MAX_CONTENT_LENGTH = 10 * 1024 * 1024  # 10 MB per request

    # Session cookie: sent only over HTTPS, hidden from JavaScript, and not sent
    # on cross-site requests. For plain-http local testing set COOKIE_SECURE=0.
    SESSION_COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "1") != "0"
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_SECURE = SESSION_COOKIE_SECURE
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"
    # Idle timeout: every request renews it; 30 quiet minutes ends the session.
    PERMANENT_SESSION_LIFETIME = timedelta(minutes=30)

    # Login lockout: after LOCKOUT_THRESHOLD wrong passwords the account is
    # locked for LOCKOUT_BASE_SECONDS, doubling with each further failure
    # (never more than LOCKOUT_MAX_SECONDS).
    LOCKOUT_THRESHOLD = 5
    LOCKOUT_BASE_SECONDS = 60
    LOCKOUT_MAX_SECONDS = 30 * 60

    # Flask-Limiter on /auth/login (per IP address). The counters live in
    # memory, so they reset when the server restarts.
    RATELIMIT_ENABLED = True
    RATELIMIT_STORAGE_URI = "memory://"
    LOGIN_RATE_LIMIT = "10 per minute"


def check_config(config):
    """Stop at startup if a secret is missing or malformed."""
    missing = [key for key in REQUIRED_KEYS if not config.get(key)]
    if missing:
        raise RuntimeError(
            "Missing " + ", ".join(missing) + ". Copy .env.example to .env and fill it in."
        )
    for key in HEX_KEYS:
        try:
            raw = bytes.fromhex(config[key])
        except ValueError:
            raw = b""
        if len(raw) != 32:
            raise RuntimeError(f"{key} must be 64 hex characters (32 bytes).")
