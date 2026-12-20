"""A01:2025 Broken Access Control: change ids in URLs and act above your rank.

Run from the repo root:   python attacks/01_idor.py
"""
from common import Lab, Report, db
from app.models import Contribution

lab = Lab()
r = Report("A01:2025 Broken Access Control: IDOR and privilege attacks", "A01")
ids = lab.ids

mallory = lab.browser("mallory")   # member of group 2 only
alice = lab.browser("alice")       # member of group 1, owns contribution 1
bob = lab.browser("bob")           # member of group 1
leader = lab.browser("leader")     # leader of group 1
instructor = lab.browser("instructor")

before_counts = lab.table_counts()
requests_403 = 0
requests_404 = 0


def attack(text, response, expected):
    """Run r.status() and remember how many 403 / 404 answers we caused."""
    global requests_403, requests_404
    requests_403 += response.status_code == 403
    requests_404 += response.status_code == 404
    r.status(text, response, expected)


# ---------------------------------------------------------------- before
r.section("Control experiment: what a lookup by id alone would do")
with lab.app.app_context():
    stolen = db.session.get(Contribution, ids["c1"])
    r.before(
        "A route that loads a record by id and nothing else hands over "
        f"contribution {stolen.id} ({stolen.versions[0].summary!r}) to ANY logged-in user.",
        "This is the bug the group-scoped lookups in guard.py are there to prevent.",
    )

# ------------------------------------------------- 1. other group's URLs
r.section("1. Mallory (group 2) changes the group id in the URL to 1")
attack("Open group 1's page", mallory.get("/groups/1"), 403)
attack("Open alice's contribution", mallory.get("/groups/1/contributions/1"), 403)
attack("Download alice's evidence file", mallory.get("/groups/1/evidence/1"), 403)
attack("Open alice's edit form", mallory.get("/groups/1/contributions/1/edit"), 403)
attack("POST an edit to alice's contribution",
       mallory.post("/groups/1/contributions/1/edit", {"summary": "hijacked"}), 403)
attack("Log work on group 1's task",
       lab.log_work(mallory, 1, 1, "I did this (I did not)"), 403)
attack("Open group 1's assign-task page", mallory.get("/groups/1/tasks/assign"), 403)

# ---------------------------------------- 2. own group URL, other group's id
r.section("2. Mallory keeps her own group id (2) but asks for group 1's record ids")
attack("Contribution 1 through group 2's URL", mallory.get("/groups/2/contributions/1"), 404)
attack("Evidence file 1 through group 2's URL", mallory.get("/groups/2/evidence/1"), 404)
attack("Edit contribution 1 through group 2's URL",
       mallory.post("/groups/2/contributions/1/edit", {"summary": "hijacked"}), 404)
attack("Log work on task 1 through group 2's URL", lab.log_work(mallory, 2, 1, "sneaky"), 404)

# ------------------------------------------- 3. same group, wrong person
r.section("3. Same group, wrong person or wrong role")
attack("Bob opens alice's edit form", bob.get("/groups/1/contributions/1/edit"), 403)
attack("Bob POSTs an edit to alice's contribution",
       bob.post("/groups/1/contributions/1/edit", {"summary": "bob was here"}), 403)
attack("The leader edits a member's contribution",
       leader.post("/groups/1/contributions/1/edit", {"summary": "leader override"}), 403)
attack("The instructor edits a contribution",
       instructor.post("/groups/1/contributions/1/edit", {"summary": "grading"}), 403)
attack("The instructor logs work (instructors only read)",
       lab.log_work(instructor, 1, 1, "instructor work"), 403)
attack("Member alice opens the assign-task page", alice.get("/groups/1/tasks/assign"), 403)
attack("Member bob POSTs a new task (acting as leader)",
       bob.post("/groups/1/tasks/assign", {
           "title": "Free points", "points": "1000", "assigned_to": str(ids["user_bob"]),
       }), 403)

# --------------------------------------------------- 4. private notes
r.section("4. Reading alice's private note")
for who, browser in (("Bob", bob), ("The leader", leader), ("The instructor", instructor)):
    page = browser.get("/groups/1/contributions/1")
    r.check(f"{who} opens alice's contribution page: the note is not in it",
            page.status_code == 200 and lab.SECRET_NOTE not in page.get_data(as_text=True),
            f"status {page.status_code}")
page = alice.get("/groups/1/contributions/1")
r.check("Control: alice herself can read her note",
        lab.SECRET_NOTE in page.get_data(as_text=True))

# ---------------------------------------------------- 5. id enumeration
r.section("5. Guessing ids: 4 group ids x 6 contribution ids, as mallory")
leaks = []
for group_id in range(1, 5):
    for contribution_id in range(1, 7):
        response = mallory.get(f"/groups/{group_id}/contributions/{contribution_id}")
        requests_403 += response.status_code == 403
        requests_404 += response.status_code == 404
        if response.status_code == 200:
            leaks.append((group_id, contribution_id))
r.check("Only mallory's own contribution (group 2, id 3) answered 200",
        leaks == [(2, 3)], f"pages that opened: {leaks}")
leaks = []
for group_id in range(1, 5):
    for file_id in range(1, 7):
        response = mallory.get(f"/groups/{group_id}/evidence/{file_id}")
        requests_403 += response.status_code == 403
        requests_404 += response.status_code == 404
        if response.status_code == 200:
            leaks.append((group_id, file_id))
r.check("Only mallory's own evidence file (group 2, id 2) was sent",
        leaks == [(2, 2)], f"files that downloaded: {leaks}")

# ------------------------------------------------ 6. mass assignment
r.section("6. Sneaking extra fields into a form (mass assignment)")
response = lab.log_work(alice, 1, 1, "Alice's real work", extra={
    "user_id": str(ids["user_bob"]), "task_id": "2", "id": "999",
    "signature": "0" * 64, "created_at": "2020-01-01",
})
with lab.app.app_context():
    newest = db.session.execute(db.select(Contribution).order_by(Contribution.id.desc())).scalars().first()
    ok = (newest.user_id == ids["user_alice"] and newest.task_id == 1 and newest.id != 999)
r.check("Extra fields user_id / task_id / id / signature were ignored", ok,
        f"stored author={newest.user_id} (alice is {ids['user_alice']}), task={newest.task_id}")
r.check("The new record's signature is still valid", lab.all_signatures_valid())

response = leader.post("/groups/1/tasks/assign", {
    "title": "Task for an outsider", "points": "2", "assigned_to": str(ids["user_mallory"]),
})
r.check("Leader cannot assign a task to someone outside the group",
        lab.table_counts()["tasks"] == before_counts["tasks"],
        f"tasks before {before_counts['tasks']}, after {lab.table_counts()['tasks']}")

# ------------------------------------------------- 7. not logged in
r.section("7. No session at all")
anon = lab.browser()
for url in ("/groups/1", "/groups/1/contributions/1", "/groups/1/evidence/1", "/"):
    response = anon.get(url)
    r.check(f"GET {url} sends the visitor to the login page",
            response.status_code == 302 and "/auth/login" in response.headers["Location"],
            f"status {response.status_code}")
r.status("POST an edit without a session",
         anon.post("/groups/1/contributions/1/edit", {"summary": "x"}), 401)

# ---------------------------------------------------- 8. redirects
r.section("8. Related check: open redirect through ?next=")
for target in ("https://evil.example/phish", "//evil.example", "/\\evil.example"):
    victim = lab.browser()
    response = victim.login("mallory", lab.passwords["mallory"], next_url=target)
    where = response.headers.get("Location", "")
    r.check(f"Login with next={target!r} stays on this site",
            response.status_code == 302 and "evil.example" not in where, f"redirected to {where!r}")

# ------------------------------------------------------ 9. CSRF
r.section("9. Forged requests: every POST route must refuse a request without a CSRF token")
post_rules = [rule for rule in lab.app.url_map.iter_rules()
              if "POST" in rule.methods and rule.endpoint != "static"]
sample = {"group_id": 1, "task_id": 1, "contribution_id": 1, "file_id": 1}
for rule in post_rules:
    url = rule.rule
    for name, value in sample.items():
        url = url.replace(f"<int:{name}>", str(value))
    who = alice if rule.endpoint != "auth.login" and rule.endpoint != "auth.register" else lab.browser()
    response = who.post(url, {"summary": "forged", "username": "alice", "password": "whatever-123"},
                        csrf=False)
    r.status(f"POST {url} with no CSRF token ({rule.endpoint})", response, 400)
r.info(f"{len(post_rules)} POST routes found by reading the app's URL map, not a hand-written list")

# ------------------------------------------------ 10. nothing changed
r.section("10. Result: did any attack change the data?")
after = lab.table_counts()
expected = dict(before_counts, contributions=before_counts["contributions"] + 1,
                contribution_versions=before_counts["contribution_versions"] + 1)
r.check("Only alice's own legitimate new contribution was added", after == expected,
        f"before {before_counts}\n{'':16}after  {after}")
r.check("Every stored record still has a valid HMAC signature", lab.all_signatures_valid())

# ------------------------------------------------ 11. was it logged?
r.section("11. Were the attacks written to the audit log?")
denied = lab.log_count("access_denied")
r.check(f"Every one of the {requests_403} denied (403) requests is in the audit log",
        denied >= requests_403, f"403 responses: {requests_403}, access_denied log rows: {denied}")
missing_logged = lab.log_count("access_denied_missing")
r.check(f"Id-guessing that ends in 404 leaves a trace ({requests_404} probes sent)",
        missing_logged >= requests_404,
        f"404 answers: {requests_404}, logged as access_denied_missing: {missing_logged}"
        " (only the edit route logs them; view, download and contribute do not)")

raise SystemExit(r.summary())
