"""Tests for app/security/crypto.py. No database or Flask app needed."""
import io
from types import SimpleNamespace

import pytest

from app.security import crypto

KEY = bytes(range(32))
OTHER_KEY = bytes(range(1, 33))


def flip_byte(data, index):
    data = bytearray(data)
    data[index] ^= 0x01
    return bytes(data)


# ---- AES-256-GCM ---------------------------------------------------------
def test_encrypt_decrypt_roundtrip():
    blob = crypto.encrypt(b"private note", KEY)
    assert crypto.decrypt(blob, KEY) == b"private note"


def test_note_helpers_roundtrip_unicode():
    blob = crypto.encrypt_note("peer review: très bien", KEY)
    assert crypto.decrypt_note(blob, KEY) == "peer review: très bien"


def test_same_plaintext_gives_different_ciphertext():
    assert crypto.encrypt(b"x", KEY) != crypto.encrypt(b"x", KEY)  # random nonce


def test_ciphertext_does_not_contain_plaintext():
    assert b"secret" not in crypto.encrypt(b"secret secret secret", KEY)


@pytest.mark.parametrize("position", ["nonce", "body", "tag"])
def test_changing_one_byte_of_ciphertext_fails(position):
    blob = crypto.encrypt(b"private note", KEY)
    index = {"nonce": 0, "body": crypto.NONCE_SIZE, "tag": len(blob) - 1}[position]
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt(flip_byte(blob, index), KEY)


def test_truncated_ciphertext_fails():
    blob = crypto.encrypt(b"private note", KEY)
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt(blob[:-1], KEY)
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt(b"", KEY)
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt(None, KEY)


def test_wrong_key_fails():
    blob = crypto.encrypt(b"private note", KEY)
    with pytest.raises(crypto.CryptoError):
        crypto.decrypt(blob, OTHER_KEY)


def test_associated_data_must_match():
    blob = crypto.encrypt(b"note", KEY, aad=b"note:1")
    assert crypto.decrypt(blob, KEY, aad=b"note:1") == b"note"
    with pytest.raises(crypto.CryptoError):  # blob moved to another row
        crypto.decrypt(blob, KEY, aad=b"note:2")


def test_bad_key_size_rejected():
    with pytest.raises(ValueError):
        crypto.encrypt(b"x", b"too short")


# ---- HMAC signature ------------------------------------------------------
RECORD = {
    "contribution_id": 7, "user_id": 2, "task_id": 3, "version": 1,
    "summary": "Wrote the introduction", "note_encrypted": b"\x01\x02",
    "files": ["ab" * 32],
}


def test_sign_and_verify():
    sig = crypto.sign_record(RECORD, KEY)
    assert len(sig) == 64
    assert crypto.verify_record(RECORD, sig, KEY)


def test_key_order_does_not_matter():
    reordered = dict(reversed(list(RECORD.items())))
    assert crypto.sign_record(reordered, KEY) == crypto.sign_record(RECORD, KEY)


@pytest.mark.parametrize(
    "field,value",
    [("user_id", 3), ("summary", "Wrote the conclusion"), ("version", 2),
     ("note_encrypted", b"\x01\x03"), ("files", ["cd" * 32])],
)
def test_changing_any_field_breaks_signature(field, value):
    sig = crypto.sign_record(RECORD, KEY)
    assert not crypto.verify_record({**RECORD, field: value}, sig, KEY)


def test_adding_or_removing_a_field_breaks_signature():
    sig = crypto.sign_record(RECORD, KEY)
    assert not crypto.verify_record({**RECORD, "extra": 1}, sig, KEY)
    shorter = {k: v for k, v in RECORD.items() if k != "files"}
    assert not crypto.verify_record(shorter, sig, KEY)


def test_changed_signature_or_wrong_key_fails():
    sig = crypto.sign_record(RECORD, KEY)
    forged = ("0" if sig[0] != "0" else "1") + sig[1:]
    assert not crypto.verify_record(RECORD, forged, KEY)
    assert not crypto.verify_record(RECORD, sig, OTHER_KEY)
    assert not crypto.verify_record(RECORD, None, KEY)


# ---- SHA-256 of files ----------------------------------------------------
def test_sha256_known_value():
    assert crypto.sha256_bytes(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_sha256_file_from_path_and_file_object(tmp_path):
    path = tmp_path / "evidence.bin"
    path.write_bytes(b"x" * 200_000)  # bigger than one chunk
    expected = crypto.sha256_bytes(b"x" * 200_000)
    assert crypto.sha256_file(path) == expected
    assert crypto.sha256_file(io.BytesIO(b"x" * 200_000)) == expected


def test_one_changed_byte_changes_file_hash():
    assert crypto.sha256_bytes(b"report v1") != crypto.sha256_bytes(b"report v2")


# ---- Hash chain ----------------------------------------------------------
def make_chain(n=4):
    entries, prev = [], crypto.GENESIS_HASH
    for i in range(1, n + 1):
        fields = dict(timestamp=f"2026-01-0{i}T10:00:00", user_id=i, group_id=1,
                      action="contribution_created", details=f"id={i}")
        h = crypto.next_hash(prev, key=KEY, **fields)
        entries.append(SimpleNamespace(id=i, prev_hash=prev, entry_hash=h, **fields))
        prev = h
    return entries


def test_good_chain_verifies():
    assert crypto.verify_chain(make_chain(), KEY) == (True, None)


def test_empty_chain_verifies():
    assert crypto.verify_chain([], KEY) == (True, None)


@pytest.mark.parametrize("field,value", [
    ("details", "id=99"), ("action", "login"), ("user_id", 42),
    ("group_id", 9), ("timestamp", "2030-01-01T00:00:00"),
])
def test_editing_an_entry_is_detected(field, value):
    chain = make_chain()
    setattr(chain[1], field, value)
    assert crypto.verify_chain(chain, KEY) == (False, 2)


def test_editing_entry_and_its_hash_breaks_next_link():
    chain = make_chain()
    chain[1].details = "forged"
    chain[1].entry_hash = crypto.next_hash(
        chain[1].prev_hash, chain[1].timestamp, chain[1].user_id,
        chain[1].group_id, chain[1].action, chain[1].details, key=KEY)
    assert crypto.verify_chain(chain, KEY) == (False, 3)


def test_deleting_a_middle_entry_is_detected():
    chain = make_chain()
    del chain[1]
    assert crypto.verify_chain(chain, KEY) == (False, 3)


def test_deleting_the_first_entry_is_detected():
    chain = make_chain()
    del chain[0]
    assert crypto.verify_chain(chain, KEY) == (False, 2)


def test_reordering_entries_is_detected():
    chain = make_chain()
    chain[1], chain[2] = chain[2], chain[1]
    assert crypto.verify_chain(chain, KEY)[0] is False


def test_changed_hash_value_is_detected():
    chain = make_chain()
    chain[2].entry_hash = flip_hex(chain[2].entry_hash)
    assert crypto.verify_chain(chain, KEY) == (False, 3)


def flip_hex(h):
    return ("0" if h[0] != "0" else "1") + h[1:]


def test_field_boundaries_cannot_be_shifted():
    a = crypto.next_hash("p", "t", 1, 1, "a|b", "c", key=KEY)
    b = crypto.next_hash("p", "t", 1, 1, "a", "b|c", key=KEY)
    assert a != b


# ---- the chain needs the secret key ---------------------------------------
def test_chain_hash_depends_on_the_key():
    args = ("p", "2026-01-01T10:00:00", 1, 1, "login", "d")
    assert crypto.next_hash(*args, key=KEY) != crypto.next_hash(*args, key=OTHER_KEY)


def test_chain_cannot_be_checked_with_the_wrong_key():
    assert crypto.verify_chain(make_chain(), OTHER_KEY)[0] is False


def test_plain_sha256_recomputation_does_not_pass():
    """What someone with only the database could do: recompute with plain SHA-256."""
    import hashlib
    import json

    chain = make_chain()
    previous = crypto.GENESIS_HASH
    for entry in chain:
        payload = json.dumps(
            [previous, entry.timestamp, entry.user_id, entry.group_id, entry.action, entry.details],
            separators=(",", ":")).encode()
        entry.prev_hash = previous
        entry.entry_hash = hashlib.sha256(payload).hexdigest()
        previous = entry.entry_hash
    assert crypto.verify_chain(chain, KEY) == (False, 1)


def test_chain_key_is_separate_from_the_record_signing_key():
    record = {"a": 1}
    assert crypto._chain_key(KEY) != KEY
    assert crypto.sign_record(record, KEY) != crypto.next_hash("p", "t", 1, 1, "a", "b", key=KEY)
