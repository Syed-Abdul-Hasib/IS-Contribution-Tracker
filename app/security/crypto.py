"""Encryption, signatures and the hash chain.

Everything here is a plain function, so it can be tested without a database.
Keys are 32 raw bytes. If a function is called without a key, it reads
AES_KEY or HMAC_KEY from the Flask config (64 hex characters in .env).
"""
import hashlib
import hmac
import json
import os
from datetime import datetime

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

NONCE_SIZE = 12  # bytes; the standard size for AES-GCM
TAG_SIZE = 16  # bytes; AES-GCM appends this to the ciphertext
GENESIS_HASH = "0" * 64  # "previous hash" of the first log entry


class CryptoError(Exception):
    """Decryption failed: wrong key, or the data was changed."""


# --------------------------------------------------------------------------
# Keys
# --------------------------------------------------------------------------
def _config_key(name):
    from flask import current_app

    return bytes.fromhex(current_app.config[name])


def _check_key(key):
    if not isinstance(key, (bytes, bytearray)) or len(key) != 32:
        raise ValueError("Key must be 32 bytes.")
    return bytes(key)


# --------------------------------------------------------------------------
# AES-256-GCM
# --------------------------------------------------------------------------
def encrypt(plaintext, key=None, aad=None):
    """Encrypt bytes. Returns nonce + ciphertext + tag.

    aad ("associated data") is not encrypted, but it is checked on decrypt.
    Use it to tie a ciphertext to its row, for example b"note:42".
    """
    key = _check_key(key if key is not None else _config_key("AES_KEY"))
    nonce = os.urandom(NONCE_SIZE)  # new random nonce every time
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def decrypt(blob, key=None, aad=None):
    """Decrypt the output of encrypt(). Raises CryptoError if anything is off."""
    key = _check_key(key if key is not None else _config_key("AES_KEY"))
    if not blob or len(blob) < NONCE_SIZE + TAG_SIZE:
        raise CryptoError("Encrypted data is too short.")
    nonce, body = blob[:NONCE_SIZE], blob[NONCE_SIZE:]
    try:
        return AESGCM(key).decrypt(nonce, body, aad)
    except InvalidTag:
        # Do not say why. Wrong key and tampering look the same on purpose.
        raise CryptoError("Decryption failed.") from None


def encrypt_note(text, key=None, aad=None):
    """Private note (str) -> bytes for ContributionVersion.note_encrypted."""
    return encrypt(text.encode("utf-8"), key, aad)


def decrypt_note(blob, key=None, aad=None):
    """bytes from note_encrypted -> str."""
    return decrypt(blob, key, aad).decode("utf-8")


# --------------------------------------------------------------------------
# HMAC-SHA256 signature of a record
# --------------------------------------------------------------------------
def _json_default(value):
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).hex()
    if isinstance(value, datetime):
        return value.isoformat()
    raise TypeError(f"Cannot sign value of type {type(value).__name__}")


def canonical_bytes(record):
    """The same dict always gives the same bytes (sorted keys, no spaces)."""
    return json.dumps(
        record, sort_keys=True, separators=(",", ":"), default=_json_default
    ).encode("utf-8")


def sign_record(record, key=None):
    """HMAC-SHA256 of a dict, as 64 hex characters.

    Put every field you want protected into the dict: contribution id,
    user id, task id, version number, summary, note_encrypted, file hashes,
    created_at. Changing any of them later breaks the signature.
    """
    key = _check_key(key if key is not None else _config_key("HMAC_KEY"))
    return hmac.new(key, canonical_bytes(record), hashlib.sha256).hexdigest()


def verify_record(record, signature, key=None):
    """True only if the signature matches. Constant-time comparison."""
    if not isinstance(signature, str):
        return False
    expected = sign_record(record, key)
    return hmac.compare_digest(expected, signature)


# --------------------------------------------------------------------------
# SHA-256 of files
# --------------------------------------------------------------------------
def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()


def sha256_file(path_or_file, chunk_size=65536):
    """SHA-256 of a file path or an open binary file, read in chunks."""
    h = hashlib.sha256()
    if isinstance(path_or_file, (str, os.PathLike)):
        with open(path_or_file, "rb") as f:
            for chunk in iter(lambda: f.read(chunk_size), b""):
                h.update(chunk)
    else:
        for chunk in iter(lambda: path_or_file.read(chunk_size), b""):
            h.update(chunk)
    return h.hexdigest()


# --------------------------------------------------------------------------
# Hash chain for the activity log
# --------------------------------------------------------------------------
def _stamp(timestamp):
    return timestamp.isoformat() if isinstance(timestamp, datetime) else str(timestamp)


def _chain_key(key=None):
    """The key for the log chain, derived from HMAC_KEY.

    Deriving a separate key (instead of using HMAC_KEY directly) means the
    record signatures and the log chain never share a key.
    """
    key = _check_key(key if key is not None else _config_key("HMAC_KEY"))
    return hmac.new(key, b"activity-log-chain-v1", hashlib.sha256).digest()


def next_hash(prev_hash, timestamp, user_id, group_id, action, details, key=None):
    """Keyed hash (HMAC-SHA256) of one log entry. It includes the previous hash.

    Changing or removing an old entry changes every hash after it, and because
    the hash needs the secret key, someone who only has the database file cannot
    recompute the chain after editing it.
    Fields are JSON-encoded so "a|b" + "c" can never equal "a" + "b|c".
    """
    payload = json.dumps(
        [prev_hash, _stamp(timestamp), user_id, group_id, action, details],
        separators=(",", ":"),
    ).encode("utf-8")
    return hmac.new(_chain_key(key), payload, hashlib.sha256).hexdigest()


def verify_chain(entries, key=None):
    """Check a whole log. `entries` must be in id order.

    Each entry needs: prev_hash, entry_hash, timestamp, user_id, group_id,
    action, details (ORM rows and plain objects both work).

    Returns (True, None) if the chain is intact, otherwise
    (False, id_of_first_bad_entry).
    Note: cutting entries off the END of the log cannot be seen from the chain
    alone. Keep an anchor outside the database: see `flask verify-chain --anchor`.
    """
    expected_prev = GENESIS_HASH
    for entry in entries:
        if not hmac.compare_digest(entry.prev_hash, expected_prev):
            return False, getattr(entry, "id", None)
        recomputed = next_hash(
            entry.prev_hash, entry.timestamp, entry.user_id,
            entry.group_id, entry.action, entry.details, key=key,
        )
        if not hmac.compare_digest(entry.entry_hash, recomputed):
            return False, getattr(entry, "id", None)
        expected_prev = entry.entry_hash
    return True, None
