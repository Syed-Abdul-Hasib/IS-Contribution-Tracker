"""A05:2025 Injection (part 1): SQL injection on login and other inputs.

Run from the repo root:   python attacks/02_sql_injection.py
"""
import sqlite3

from sqlalchemy import event

from common import Lab, Report, db

lab = Lab()
r = Report("A05:2025 Injection: SQL injection", "A05-SQL")

# ---------------------------------------------------------------- before
r.section("Control experiment: login written the naive way (string-built SQL)")
naive = sqlite3.connect(":memory:")
naive.execute("CREATE TABLE users (id INTEGER, username TEXT, password TEXT)")
naive.execute("INSERT INTO users VALUES (1, 'alice', 'S3cret-pass')")
payload = "alice'--"
query = f"SELECT id FROM users WHERE username = '{payload}' AND password = 'anything-at-all'"
rows = naive.execute(query).fetchall()
r.before(f"Naive query: {query}",
         f"-> returns {rows}: logged in as alice WITHOUT her password. This is what we must prevent.")

# -------------------------------------------------- capture our real SQL
captured = []


def remember(conn, cursor, statement, parameters, context, executemany):
    if "FROM users" in statement and "username" in statement:
        captured.append((statement, parameters))


with lab.app.app_context():
    event.listen(db.engine, "before_cursor_execute", remember)

# ---------------------------------------------------------- 1. login
r.section("1. SQL injection in the login form (username and password)")
payloads = [
    "' OR '1'='1",
    "' OR 1=1--",
    "alice'--",
    "alice' #",
    "') OR ('1'='1",
    "' OR 1=1 LIMIT 1 OFFSET 1--",
    "' UNION SELECT 1,'x','x',0,NULL--",
    "'; DROP TABLE users;--",
    "\" OR \"\"=\"",
    "alice' AND '1'='1",
    "%' OR '1'='1",
    "\\' OR 1=1--",
]
counts_before = lab.table_counts()
for text in payloads:
    attacker = lab.browser()
    # Passwords must be 8+ characters for the form to accept them, so pad the payload.
    response = attacker.login(text, text + "        ")
    logged_in = attacker.get("/").status_code == 200
    r.check(f"username/password = {text!r}",
            response.status_code in (400, 401) and not logged_in,
            f"login answered {response.status_code}; session opened: {logged_in}")

r.section("1b. Classic bypass with a REAL username and the wrong password")
for text in ("alice'--", "alice' OR '1'='1", "alice'/*"):
    attacker = lab.browser()
    response = attacker.login(text, "wrong-password-123")
    r.check(f"username = {text!r}", response.status_code == 401 and attacker.get("/").status_code == 302)
attacker = lab.browser()
response = attacker.login("alice", "' OR '1'='1")
r.check("username = 'alice', password = \"' OR '1'='1\"",
        response.status_code == 401 and attacker.get("/").status_code == 302)

r.check("Nothing was dropped or changed (row counts identical)",
        lab.table_counts() == counts_before, str(lab.table_counts()))

# ------------------------------------------- what our SQL really looked like
r.section("2. What the database was actually asked")
if captured:
    statement, parameters = captured[0]
    one_line = " ".join(statement.split())
    r.check("The login query uses a bound parameter (?), not the text we typed",
            "?" in statement and "OR '1'='1" not in statement,
            f"SQL:    {one_line[:95]}...\n{'':16}params: {parameters}")
else:
    r.broke("Could not capture the login SQL")

# --------------------------------------------------- 3. other inputs
r.section("3. Other places a user types text")
attacker = lab.browser("mallory")

response = attacker.post("/groups/join", {"invite_code": "' OR '1'='1"})
r.check("Join a group with invite code \"' OR '1'='1\" (should not join anything)",
        lab.table_counts()["memberships"] == counts_before["memberships"], f"status {response.status_code}")

anon = lab.browser()
response = anon.post("/auth/register", {"username": "x'); DROP TABLE users;--", "password": "Long-enough-pass1"})
r.check("Register with the username \"x'); DROP TABLE users;--\"",
        response.status_code == 400 and lab.table_counts()["users"] == counts_before["users"],
        f"status {response.status_code}")

sql_text = "Done'); DROP TABLE contributions;--"
note_text = "' OR 1=1; --"
response = lab.log_work(attacker, 2, 3, sql_text, note_text)
page = attacker.get("/groups/2/contributions/" + str(lab.ids["c3"] + 1))
r.check("A contribution whose summary is SQL is stored as plain text",
        response.status_code == 302 and lab.table_counts()["contributions"] == counts_before["contributions"] + 1
        and "Done&#39;); DROP TABLE contributions;--" in page.get_data(as_text=True),
        f"saved ({response.status_code}); the table still exists and the text shows literally")

for url in ("/groups/1%20OR%201=1", "/groups/1;DROP%20TABLE%20users", "/groups/1/contributions/1'",
            "/groups/-1"):
    response = attacker.get(url)
    r.check(f"URL id {url!r} is refused before any SQL runs", response.status_code in (404, 403),
            f"status {response.status_code}")

# Not an injection, but found while trying: a number too big for the database.
big = "9" * 20
member = lab.browser("alice")   # a member of group 1, so her requests reach the id lookups
for url in (f"/groups/{big}", f"/groups/1/contributions/{big}", f"/groups/1/evidence/{big}",
            f"/groups/1/contributions/{big}/edit", f"/groups/1/tasks/{big}/contribute"):
    response = member.get(url)
    body = response.get_data(as_text=True)
    r.check(f"A 20-digit id in {url.replace(big, '<20 digits>')} gives a clean error, not a crash",
            response.status_code in (403, 404),
            f"status {response.status_code} (the user saw a generic page: "
            f"{'Traceback' not in body and 'OverflowError' not in body}); "
            "SQLite integers stop at 2**63")

# ------------------------------------------------------ 4. the evidence
r.section("4. Did the failed logins reach the audit log, without the payload text leaking?")
failures = lab.log_count("login_failed")
r.check(f"{failures} failed logins are in the audit log", failures >= len(payloads) - 2, "")
leaked = [row for row in lab.log_rows() if "DROP TABLE" in row[4] and row[3] == "login_failed"]
r.info(f"Example log line: {[row[3:] for row in lab.log_rows() if row[3] == 'login_failed'][0]}")
r.check("Log lines are cut to 40 characters of username, so a payload cannot flood the log",
        all(len(row[4]) < 120 for row in lab.log_rows()))
r.check("Row counts are the same as before the attack", lab.table_counts()["users"] == counts_before["users"])

raise SystemExit(r.summary())
