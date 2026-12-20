"""A09:2025 Security Logging and Alerting Failures: erase or forge the audit trail.

Run from the repo root:   python attacks/05_log_tampering.py
"""
import hashlib
import json
import os
import sqlite3
from datetime import datetime

from common import Lab, Report
from app.security import crypto
from app.security.audit import verify_log

r = Report("A09:2025 Security Logging and Alerting Failures: attacking the audit log", "A09")


# ---------------------------------------------------------------- helpers
def new_lab():
    """A fresh lab with a little history in its audit log."""
    lab = Lab(keep=False)
    lab.browser().login("alice", "wrong-password-123")   # failed login, logged
    lab.browser().login("mallory", "wrong-password-456")
    return lab


def verdict(lab):
    with lab.app.app_context():
        return verify_log()   # (ok, first_bad_id, count, head_hash)


def raw(lab, *statements):
    """Run SQL straight on the database file, as someone who can reach it."""
    connection = sqlite3.connect(lab.db_path)
    try:
        for text, params in [(s, ()) if isinstance(s, str) else s for s in statements]:
            connection.execute(text, params)
        connection.commit()
    finally:
        connection.close()   # always release the file, even when the database says no


def drop_triggers(lab):
    raw(lab, "DROP TRIGGER IF EXISTS activity_log_no_update",
        "DROP TRIGGER IF EXISTS activity_log_no_delete")


def plain_hash(previous, stamp, user_id, group_id, action, details):
    """What the chain used to be, and the best an attacker WITHOUT the key can try."""
    payload = json.dumps([previous, stamp.isoformat(), user_id, group_id, action, details],
                         separators=(",", ":")).encode()
    return hashlib.sha256(payload).hexdigest()


def rewrite_whole_chain(lab, hash_function=plain_hash):
    """Recompute every hash after an edit. Without the secret key, the attacker can
    only use plain SHA-256."""
    connection = sqlite3.connect(lab.db_path)
    rows = connection.execute(
        "SELECT id, timestamp, user_id, group_id, action, details FROM activity_log ORDER BY id"
    ).fetchall()
    previous = crypto.GENESIS_HASH
    for row_id, timestamp, user_id, group_id, action, details in rows:
        new_hash = hash_function(previous, datetime.fromisoformat(timestamp),
                                 user_id, group_id, action, details)
        connection.execute("UPDATE activity_log SET prev_hash = ?, entry_hash = ? WHERE id = ?",
                           (previous, new_hash, row_id))
        previous = new_hash
    connection.commit()
    connection.close()


# ------------------------------------------------------------ main lab
lab = new_lab()
alice, bob, mallory = lab.browser("alice"), lab.browser("bob"), lab.browser("mallory")
mallory.get("/groups/1")                                       # denied, logged
bob.post("/groups/1/contributions/1/edit", {"summary": "x"})   # denied, logged
lab.log_work(alice, 1, 1, "More honest work")

ok, _, count, saved_head = verdict(lab)
r.section("0. Baseline")
r.check(f"The untouched log of {count} entries verifies", ok)
r.info(f"Head hash saved outside the server (as the README advises): {saved_head[:24]}...")

# ----------------------------------------------------- the triggers
r.section("1. Attacker with write access to the database file, triggers in place")
target = lab.log_rows()[4][0]
for text, query in [
    ("UPDATE: change what a log entry says",
     f"UPDATE activity_log SET details = 'nothing to see' WHERE id = {target}"),
    ("UPDATE: blame someone else", "UPDATE activity_log SET user_id = 3 WHERE action LIKE 'access_denied%'"),
    ("DELETE: erase one entry", f"DELETE FROM activity_log WHERE id = {target}"),
    ("DELETE: erase every denied-access entry", "DELETE FROM activity_log WHERE action LIKE 'access_denied%'"),
    ("DELETE: wipe the whole log", "DELETE FROM activity_log"),
]:
    try:
        raw(lab, query)
        r.broke(text, "the database accepted it")
    except sqlite3.DatabaseError as error:
        r.held(text, f"database refused: {error}")
r.check("The log is exactly as before", verdict(lab)[3] == saved_head)

# --------------------------------------------- after dropping the triggers
r.section("2. Attacker also drops the triggers (a deliberate step), then edits")
drop_triggers(lab)
raw(lab, f"UPDATE activity_log SET details = 'ip=127.0.0.1 | nothing to see' WHERE id = {target}")
ok, bad_id, _, _ = verdict(lab)
r.check("Edit one entry: verify-chain names the exact entry", not ok and bad_id == target,
        f"verify-chain says: first broken entry is id {bad_id}")

result = lab.app.test_cli_runner().invoke(args=["verify-chain"])
r.check("The command  flask verify-chain  reports it and exits with an error code",
        result.exit_code == 1 and "TAMPERING DETECTED" in result.output,
        f"exit code {result.exit_code}; {result.output.strip()}")

lab2 = new_lab()
middle = lab2.log_rows()[len(lab2.log_rows()) // 2][0]
drop_triggers(lab2)
raw(lab2, f"DELETE FROM activity_log WHERE id = {middle}")
ok2, bad2, _, _ = verdict(lab2)
r.check("Delete a middle entry to hide an event: the gap is detected", not ok2,
        f"verify-chain says: first broken entry is id {bad2} (the entry after the hole)")

# ------------------------------------------------ no key, no luck
r.section("3. Someone with the database file but NOT the secret key")
lab3 = new_lab()
anchor3 = os.path.join(lab3.tmp, "anchor.txt")
runner3 = lab3.app.test_cli_runner()
runner3.invoke(args=["verify-chain", "--anchor", anchor3])        # the saved copy of the log's head
last_ids = [row[0] for row in lab3.log_rows()][-2:]
drop_triggers(lab3)
raw(lab3, f"DELETE FROM activity_log WHERE id >= {last_ids[0]}")
plain = runner3.invoke(args=["verify-chain"])
anchored = runner3.invoke(args=["verify-chain", "--anchor", anchor3])
r.check("Delete the NEWEST entries (erase the end of the story): caught by the off-server anchor",
        anchored.exit_code == 1,
        f"verify-chain alone says exit {plain.exit_code} (it cannot see this); "
        f"with --anchor: exit {anchored.exit_code}, {anchored.output.strip()}")

lab4 = new_lab()
drop_triggers(lab4)
raw(lab4, "UPDATE activity_log SET details = 'ip=10.0.0.1 | nothing happened' WHERE action = 'login_failed'")
rewrite_whole_chain(lab4)
ok4, bad4, _, _ = verdict(lab4)
r.check("Edit an entry AND recompute every hash after it (plain SHA-256, no key): detected", not ok4,
        f"verify-chain says: first broken entry is id {bad4}")

lab5 = new_lab()
last_hash = lab5.sql("SELECT entry_hash FROM activity_log ORDER BY id DESC LIMIT 1")[0][0]
stamp = datetime(2026, 12, 1, 3, 0, 0)
forged = "ip=127.0.0.1 | forged: alice downloaded the exam answers"
raw(lab5, ("INSERT INTO activity_log (timestamp, user_id, group_id, action, details, prev_hash, entry_hash) "
           "VALUES (?, 2, 1, 'evidence_downloaded', ?, ?, ?)",
           (stamp.isoformat(sep=" "), forged, last_hash,
            plain_hash(last_hash, stamp, 2, 1, "evidence_downloaded", forged))))
ok5, bad5, count5, _ = verdict(lab5)
r.check("Append a forged entry that blames alice (INSERT is allowed, but the hash needs the key): detected",
        not ok5, f"verify-chain says: first broken entry is id {bad5} (of {count5})")

lab6 = new_lab()
anchor6 = os.path.join(lab6.tmp, "anchor.txt")
lab6.app.test_cli_runner().invoke(args=["verify-chain", "--anchor", anchor6])
key = bytes.fromhex(lab6.hmac_key)
drop_triggers(lab6)
raw(lab6, "UPDATE activity_log SET details = 'ip=10.0.0.1 | nothing happened' WHERE action = 'login_failed'")
rewrite_whole_chain(lab6, lambda *a: crypto.next_hash(*a, key=key))
ok6, _, _, _ = verdict(lab6)
caught = lab6.app.test_cli_runner().invoke(args=["verify-chain", "--anchor", anchor6])
r.limit("Someone who ALSO steals HMAC_KEY can rebuild the chain: verify-chain alone says OK",
        f"chain valid: {ok6}. The off-server anchor still exposes changes to anything older than its "
        f"last update (exit {caught.exit_code}). Keep HMAC_KEY out of the database and backups, "
        "and keep the anchor on another machine.")

# ---------------------------------------------------------- alerting
r.section("4. Logging AND alerting (the 2025 wording of this category)")
actions = {row[3] for row in lab.log_rows()}
needed = {"login", "login_failed", "access_denied_group", "access_denied_owner", "contribution_created"}
r.check("Security events are recorded: logins, failures, denials, uploads", needed <= actions,
        ", ".join(sorted(actions)))

lab7 = new_lab()
anchor7 = os.path.join(lab7.tmp, "anchor.txt")
runner7 = lab7.app.test_cli_runner()
clean = runner7.invoke(args=["verify-chain", "--anchor", anchor7])
drop_triggers(lab7)
raw(lab7, "UPDATE activity_log SET action = 'x' WHERE id = 1")
broken = runner7.invoke(args=["verify-chain", "--anchor", anchor7])
r.check("An unattended check (cron or a timer) can alert: exit code 0 when clean, 1 on tampering",
        clean.exit_code == 0 and broken.exit_code == 1,
        f"clean run: exit {clean.exit_code}; after tampering: exit {broken.exit_code}. "
        "Schedule it with the cron line in docs/audit-log-check.md")

secrets_to_find = [lab.SECRET_NOTE] + list(lab.passwords.values())
leaked = [row for row in lab.log_rows() if any(word in row[4] for word in secrets_to_find)]
r.check("No password or private note text ever reached the log", not leaked, f"leaks found: {len(leaked)}")

raise SystemExit(r.summary())
