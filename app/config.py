"""App settings. Secrets come from the .env file, never from the code."""
import os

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
