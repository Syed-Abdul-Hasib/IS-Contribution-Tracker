"""A08:2025 Software or Data Integrity Failures: swap files and edit rows by hand.

Run from the repo root:   python attacks/04_evidence_swap.py
"""
import os

from common import Lab, Report, db
from app.contributions.service import sign_version
from app.models import ContributionVersion
from app.security import crypto

lab = Lab()
r = Report("A08:2025 Software or Data Integrity Failures: tampering with stored data", "A08")
alice, bob = lab.browser("alice"), lab.browser("bob")
aes = bytes.fromhex(lab.aes_key)
EVIL = b"EVIL-REPLACEMENT-CONTENT"


def disk(stored):
    return os.path.join(lab.upload_dir, stored)


def fresh(text="Alice's genuine evidence"):
    contribution_id, file_id, stored = lab.new_evidence(alice, 1, 1, text)
    return contribution_id, file_id, stored, text.encode()


def attempt(file_id):
    """Bob downloads the file. Returns (response, message shown to him)."""
    response = bob.get(f"/groups/1/evidence/{file_id}")
    message = ""
    if response.status_code == 302:
        message = bob.get(response.headers["Location"]).get_data(as_text=True)
    return response, message


def refused(text, file_id, marker=EVIL):
    before = lab.log_count("tamper_detected")
    response, page = attempt(file_id)
    served = response.get_data()
    ok = (response.status_code != 200 and marker not in served
          and "failed its integrity check" in page
          and "Traceback" not in page and "Traceback" not in served.decode(errors="ignore")
          and lab.log_count("tamper_detected") == before + 1)
    r.check(text, ok, f"download answered {response.status_code}; Bob was told the file failed its "
                      f"integrity check: {'failed its integrity check' in page}; "
                      f"logged as tamper_detected: {lab.log_count('tamper_detected') == before + 1}")


# ------------------------------------------------------------- baseline
r.section("0. Baseline: an untouched file downloads correctly")
_, file_id, stored, original = fresh()
response, _ = attempt(file_id)
r.check("Bob downloads alice's file and gets exactly the bytes she uploaded",
        response.status_code == 200 and response.get_data() == original)
with open(disk(stored), "rb") as f:
    on_disk = f.read()
r.check("On disk the file is ciphertext: the original text is not in it",
        original not in on_disk and b"genuine" not in on_disk, f"{len(on_disk)} bytes of noise")

# ---------------------------------------------------- swapping the file
r.section("1. Attacker with access to the uploads folder only (no keys)")
_, fid, stored, _ = fresh()
with open(disk(stored), "wb") as f:
    f.write(EVIL * 10)
refused("Overwrite the evidence file with the attacker's own bytes", fid)

_, fid_a, stored_a, _ = fresh("File A, belongs to one task")
_, fid_b, stored_b, _ = fresh("File B, belongs to another")
with open(disk(stored_b), "rb") as f:
    blob_b = f.read()
with open(disk(stored_a), "wb") as f:
    f.write(blob_b)
refused("Copy file B's valid ciphertext over file A (swap between two files)", fid_a,
        marker=b"File B, belongs")

_, fid, stored, _ = fresh()
with open(disk(stored), "rb") as f:
    blob = bytearray(f.read())
blob[len(blob) // 2] ^= 0x01
with open(disk(stored), "wb") as f:
    f.write(bytes(blob))
refused("Flip one single bit inside the file", fid)

_, fid, stored, _ = fresh()
with open(disk(stored), "rb") as f:
    blob = f.read()
with open(disk(stored), "wb") as f:
    f.write(blob[: len(blob) // 2])
refused("Cut the file in half", fid)

_, fid, stored, _ = fresh()
os.remove(disk(stored))
refused("Delete the file from disk", fid)

# ------------------------------------------------- insider with the AES key
r.section("2. Insider who also has the encryption key")
_, fid, stored, _ = fresh()
with open(disk(stored), "wb") as f:
    f.write(crypto.encrypt(EVIL, key=aes, aad=stored.encode()))
refused("Re-encrypt the attacker's file properly under the right name", fid)

r.section("3. Insider with the encryption key AND write access to the database")
_, fid, stored, _ = fresh()
with open(disk(stored), "wb") as f:
    f.write(crypto.encrypt(EVIL, key=aes, aad=stored.encode()))
lab.sql("UPDATE evidence_files SET sha256 = ?, size = ? WHERE id = ?",
        (crypto.sha256_bytes(EVIL), len(EVIL), fid))
refused("Also change the stored SHA-256 so file and hash agree", fid)
cid = lab.sql("SELECT contribution_id FROM contribution_versions v JOIN evidence_files e "
              "ON e.version_id = v.id WHERE e.id = ?", (fid,))[0][0]
page = bob.get(f"/groups/1/contributions/{cid}").get_data(as_text=True)
r.check("The contribution page itself now says SIGNATURE FAILED",
        "SIGNATURE FAILED" in page)

# --------------------------------------------------- hand-edited rows
r.section("4. Editing database rows by hand (attacker with write access, no HMAC key)")


def page_flags_tampering(contribution_id):
    page = bob.get(f"/groups/1/contributions/{contribution_id}").get_data(as_text=True)
    return "SIGNATURE FAILED" in page


cid, _, _, _ = fresh()
lab.sql("UPDATE contribution_versions SET summary = 'Alice did everything herself' "
        "WHERE contribution_id = ?", (cid,))
r.check("Change the text of a contribution", page_flags_tampering(cid))

before_versions = lab.table_counts()["contribution_versions"]
before_log = lab.log_count("tamper_detected")
response = alice.post(f"/groups/1/contributions/{cid}/edit", {"summary": "building on tampered data"})
r.check("Alice cannot edit on top of the tampered record",
        lab.table_counts()["contribution_versions"] == before_versions
        and lab.log_count("tamper_detected") == before_log + 1,
        "no new version was written; the attempt was logged as tamper_detected")

cid, _, _, _ = fresh()
lab.sql("UPDATE contributions SET user_id = ? WHERE id = ?", (lab.ids["user_bob"], cid))
r.check("Change who the contribution belongs to (claim someone else's work)",
        page_flags_tampering(cid))

cid, _, _, _ = fresh()
lab.sql("UPDATE contribution_versions SET created_at = '2020-01-01 09:00:00.000000' "
        "WHERE contribution_id = ?", (cid,))
r.check("Backdate a contribution (to beat a deadline)", page_flags_tampering(cid))

cid, _, _, _ = fresh()
lab.sql("UPDATE contribution_versions SET note_encrypted = (SELECT note_encrypted FROM "
        "contribution_versions WHERE contribution_id = ?) WHERE contribution_id = ?",
        (lab.ids["c1"], cid))
r.check("Paste alice's private-note ciphertext onto another contribution", page_flags_tampering(cid))

cid, _, _, _ = fresh()
lab.sql("UPDATE contribution_versions SET signature = ? WHERE contribution_id = ?",
        ("0" * 64, cid))
r.check("Overwrite the signature with a made-up one", page_flags_tampering(cid))

# ---------------------------------------- things that are NOT protected
r.section("5. Tampering the defences do not catch (findings)")
before = lab.sql("SELECT points, deadline FROM tasks WHERE id = 1")[0]
lab.sql("UPDATE tasks SET points = 1000, deadline = '2099-01-01 00:00:00.000000' WHERE id = 1")
page = bob.get("/groups/1").get_data(as_text=True)
flagged = any(word in page.lower() for word in ("tamper", "signature failed", "integrity"))
r.check("Change a task's points and deadline by hand: the app flags the task as changed",
        flagged, f"points {before[0]} -> 1000 and the deadline moved to 2099; "
                 f"the group page shows 1000 points with no warning: {'1000' in page and not flagged}")
lab.sql("UPDATE tasks SET points = ?, deadline = ? WHERE id = 1", before)  # put it back

lab.sql("UPDATE memberships SET role = 'leader' WHERE user_id = ?", (lab.ids["user_bob"],))
response = bob.get("/groups/1/tasks/assign")
r.check("Make bob a leader by editing the memberships table: the app notices",
        response.status_code != 200,
        f"bob opened the leader-only page (status {response.status_code}); roles are not signed")
lab.sql("UPDATE memberships SET role = 'member' WHERE user_id = ?", (lab.ids["user_bob"],))

cid, _, _, _ = fresh()
bob_edit_target = alice.post(f"/groups/1/contributions/{cid}/edit", {"summary": "second version by alice"})
versions = lab.sql("SELECT number FROM contribution_versions WHERE contribution_id = ?", (cid,))
lab.sql("DELETE FROM evidence_files WHERE version_id IN (SELECT id FROM contribution_versions "
        "WHERE contribution_id = ? AND number = 2)", (cid,))
lab.sql("DELETE FROM contribution_versions WHERE contribution_id = ? AND number = 2", (cid,))
page = bob.get(f"/groups/1/contributions/{cid}").get_data(as_text=True)
log_says = lab.log_count("contribution_edited")
r.check("Delete a whole version row (hide an edit): the app notices",
        "SIGNATURE FAILED" in page or "missing" in page.lower(),
        f"versions before {[v[0] for v in versions]}, after delete only version 1 shows, all signatures "
        f"'valid'; the audit log still lists {log_says} edit(s), but nothing compares log and data")

# ------------------------------------------------- known limit
r.section("6. Known limit: someone holding the HMAC key can re-sign (server compromise)")
cid, _, _, _ = fresh()
with lab.app.app_context():
    version = db.session.execute(db.select(ContributionVersion).filter_by(contribution_id=cid)).scalars().first()
    version.summary = "Forged by someone with the server's keys"
    sign_version(version)   # needs HMAC_KEY from the server's configuration
    db.session.commit()
page = bob.get(f"/groups/1/contributions/{cid}").get_data(as_text=True)
forged_accepted = "Forged by someone" in page and "signature valid" in page and "SIGNATURE FAILED" not in page
if forged_accepted:
    r.limit("Rewrite a record AND re-sign it with the stolen HMAC key: shown as 'signature valid'",
            "Without HMAC_KEY this is impossible (section 4). The key must stay out of the database "
            "and the backups. See Task 6 of the design report.")
else:
    r.held("Rewrite a record and re-sign it with the HMAC key: still caught")

# ------------------------------------------------- the trail
r.section("7. The trail the attacks left in the audit log")
tamper = [row for row in lab.log_rows() if row[3] == "tamper_detected"]
r.info(f"{len(tamper)} tamper_detected entries. Two examples:")
for row in tamper[:2]:
    print(f"{'':16}id {row[0]}: {row[4]}")

raise SystemExit(r.summary())
