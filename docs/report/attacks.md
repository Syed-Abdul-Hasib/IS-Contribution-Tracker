# Attack and Defence

CS-353 Information Security, Secure Group Project Contribution Tracker.
Section written by Zainab Waqas. Scripts: `attacks/`. Screenshots: `docs/screenshots/`.

## 1. What we did

After building the app we attacked it ourselves, the way an outsider or a dishonest group member
would. We did this for four items of the **OWASP Top 10:2025**, the standard list of the most serious
web application risks:

| OWASP item | In plain words | Why it matters for this project |
|---|---|---|
| **A01** Broken Access Control | Using someone else's data or rights by changing an id in a URL, or by acting above your role | The whole project is about *who did what*: one member must not touch another's records |
| **A05** Injection | Typing code (SQL, HTML, JavaScript) where text is expected, so the app runs it | Members type summaries, notes and file names that other people then view |
| **A08** Software or Data Integrity Failures | Changing stored data (files, database rows) without the app noticing | The history is only worth something if a change *shows* |
| **A09** Security Logging and Alerting Failures | Security events are not recorded, can be erased, or nobody is told | The audit log is our proof of what happened |

(In the 2025 list, SQL injection and cross-site scripting both belong to A05 Injection.)

### Method

Each attack is a Python script that anyone can rerun (`python attacks/run_all.py`, see section 7).
A script builds a throwaway copy of the app (temporary database, temporary uploads folder, fresh
random keys, 6 users in 2 groups), attacks it over HTTP like a browser would, and prints one line
per attack:

- `HELD`: the defence stopped the attack.
- `BROKE`: the attack worked. This is a bug, and each one has a GitHub issue (section 6).
- `BEFORE`: a *control experiment*. A few lines of naive code show what the same attack does when
  the defence is missing. This is not our code, it is the "before" picture.
- `LIMIT`: a known limit of the design.

CSRF protection stays on during the attacks. The login rate limit is off, because the scripts send
many logins in a row (the lockout and the rate limit have their own tests in `tests/test_security.py`).

### Result at a glance

| Script | OWASP item | Defence held | Attack worked | Known limit |
|---|---|---:|---:|---:|
| `01_idor.py` | A01 Broken Access Control | 46 | 1 | 0 |
| `02_sql_injection.py` | A05 Injection (SQL) | 28 | 5 | 0 |
| `03_xss.py` | A05 Injection (XSS, templates, files) | 35 | 0 | 0 |
| `04_evidence_swap.py` | A08 Data Integrity | 16 | 3 | 1 |
| `05_log_tampering.py` | A09 Logging and Alerting | 12 | 4 | 0 |
| **Total** | | **137** | **13** | **1** |

The 13 attacks that worked come from **six different bugs** (section 6). None of them lets an outsider
read another group's data. The most serious one is about the audit log (F5).

![Summary of all five scripts](../screenshots/ALL-run-all-summary.png)

---

## 2. A01 Broken Access Control

**Attack.** Log in as Mallory (member of group 2 only) and try to reach group 1's data by changing ids
in the URL (`/groups/1/contributions/1`), by keeping her own group id but asking for another group's
record, by editing someone else's work, by opening leader-only pages as a member, by reading another
member's private note, by guessing ids in a loop, by adding extra form fields, and by sending
requests with no login or no CSRF token. Script: `attacks/01_idor.py`.

**Before (no defence).** A route that loads a record by id and nothing else gives alice's contribution
to *any* logged-in user. The script prints this as the control experiment.

**After (our app).**

| What the attacker tried | Result |
|---|---|
| Group 1's page, contribution, evidence file, edit form and assign-task page, using group id 1 | 403 for all, and logged |
| Own group id (2) with group 1's record ids | 404 (the lookup is scoped by group) |
| Bob edits alice's contribution; the leader edits it; the instructor edits or logs work | 403 |
| A member opens the assign-task page or posts a task as if leader | 403 |
| Reading alice's private note as bob, the leader or the instructor | note is not in the page (only alice sees it) |
| 24 contribution ids and 24 evidence ids tried across 4 groups | only Mallory's own record answered |
| Extra form fields `user_id`, `task_id`, `signature` | ignored: the record is still alice's and its signature is valid |
| Assign a task to someone outside the group | no task created |
| No session | page requests go to the login page; a POST gets 401 |
| `?next=https://evil.example`, `//evil.example` | login stays on our site |
| Every one of the 8 POST routes without a CSRF token | 400 |
| Did any attack change the data? | no: only alice's own legitimate contribution was added, all signatures valid |
| Were the 50 denied requests logged? | yes (51 `access_denied` log rows) |

![IDOR attacks refused](../screenshots/A01-idor-defence-holds.png)

**Defences that did this.** Group, role and ownership checks on every route (`security/guard.py`),
every query filtered by `group_id`, private notes shown to their author only, a redirect filter for
`?next=`, and CSRF tokens (Flask-WTF). The server makes each decision. Hidden buttons are only for
usability.

**What broke: F1.** Guessing ids that lead to a 404 is almost invisible. Only the edit route writes a
log entry: 13 of the 14 probes in the script left no trace, so someone could scan ids without anyone
seeing it.

---

## 3. A05 Injection

### 3.1 SQL injection

**Attack.** 12 classic payloads in both login fields (`' OR '1'='1`, `alice'--`, `'; DROP TABLE users;--`,
a `UNION SELECT`, and others), the `alice'--` bypass with a *real* username, injection in the invite
code, the registration form, a contribution summary and the URL. Script: `attacks/02_sql_injection.py`.

**Before (no defence).** A login written with string-built SQL (`WHERE username = '{input}'`) lets
`alice'--` log in as alice **without her password**. The script runs exactly that query on a small
database to show it.

**After (our app).** All 12 payloads give 401 and open no session, the real-username bypasses fail,
no table is dropped or changed (row counts identical before and after), the invite-code and
registration attacks do nothing, and a contribution whose text is `Done'); DROP TABLE contributions;--`
is stored and shown as plain text. We also captured the SQL the database really received: the login
query contains a `?` placeholder and the payload `' OR '1'='1` travels separately as a parameter, so it
can never become part of the command.

![SQL injection refused](../screenshots/A05-sqli-defence-holds.png)

**Defence.** SQLAlchemy sends every value as a bound parameter; the form validators and the
username pattern reject odd input early; URL ids must be integers.

**What broke: F2** (found while trying huge numbers in URLs; closest OWASP item is A10:2025 Mishandling
of Exceptional Conditions). An id of 2^63 or more (for example 20 nines) makes SQLite raise an
`OverflowError`, so every route that takes an id answers **500**. The user sees only our generic error
page, but it is an unhandled crash. It is not an injection and no data is exposed.

### 3.2 Cross-site scripting (XSS) and template injection

**Attack.** 5 script payloads (`<script>`, `<img onerror>`, `<svg onload>`, a `javascript:` link, an
`<iframe>`) planted in a contribution summary and private note, in task titles and descriptions, in a
group name and in an evidence file name. Then 4 victims (a member, the leader, the instructor and the
author) load 28 pages. Also hostile uploads (`.html`, `.svg`, `.exe`, `.php`, a script renamed `.png`)
and template injection (`{{7*7}}`, `{{config.SECRET_KEY}}`). Script: `attacks/03_xss.py`.

**Before (no defence).** With template escaping switched off, the payload reaches the browser as a real
`<script>` element and would run in every viewer's session.

**After (our app).** Across all 28 pages there are **0** script elements, **0** `on...=` handlers,
**0** frames and **0** `javascript:` links, and no payload appears in raw form. Each payload is shown
as visible text, for example `&lt;img src=x onerror=...&gt;`. The second layer also holds: every page
carries a Content-Security-Policy (`default-src 'self'`, no `unsafe-inline`), `X-Frame-Options: DENY`,
`nosniff` and `no-store`. Uploads of `.html`, `.svg`, `.exe` and `.php` are refused with 400, a script
renamed `.png` is refused because its contents do not match, an HTML document uploaded as `.txt`
downloads as a `text/plain` attachment, and file names are cleaned and replaced by random names on disk.
`{{7*7}}` is printed literally and `SECRET_KEY` never appears.

![XSS payload shown as text in the browser](../screenshots/A05-xss-browser.png)

**Defence.** Jinja2 auto-escaping, a strict Content-Security-Policy, upload checks (type, content and
size), downloads sent as attachments. Nothing broke here.

---

## 4. A08 Software or Data Integrity Failures

**Attack.** Two kinds. First, swap evidence files on disk: overwrite with the attacker's bytes, copy one
valid file over another, flip one bit, cut the file in half, delete it, and (as an insider holding the
encryption key) re-encrypt a malicious file correctly, even changing the stored SHA-256 as well.
Second, edit database rows by hand: change a contribution's text, its author, its date, paste another
member's encrypted note onto it, overwrite its signature. Script: `attacks/04_evidence_swap.py`.

**Before (no defence).** A plain stored file with no checks would be served exactly as found, so the
attacker's replacement would reach the next person to download it, and a hand-edited row would look
like any other.

**After (our app).**

| Attacker's move | What catches it | Result |
|---|---|---|
| Overwrite the file with other bytes (no keys) | AES-256-GCM authentication tag | download refused |
| Copy file B's valid ciphertext over file A | the file name is bound into the encryption (associated data) | refused |
| Flip one bit, or cut the file in half, or delete it | GCM tag, or missing file | refused, no stack trace |
| Insider re-encrypts a malicious file under the right name | SHA-256 stored at upload does not match | refused |
| Insider also rewrites the SHA-256 in the database | the version's HMAC signature covers the file hashes | refused; page shows **SIGNATURE FAILED** |
| Edit the text, the author or the date of a contribution | HMAC-SHA256 signature | SIGNATURE FAILED on the page |
| Paste another member's note ciphertext | signature and note binding | SIGNATURE FAILED |
| Overwrite the signature with a made-up value | HMAC (needs the secret key) | SIGNATURE FAILED |
| Edit a record that was tampered with | the app re-checks the whole history first | edit blocked, nothing written |

Every refused download and blocked edit also wrote a `tamper_detected` entry to the audit log.

![Evidence swaps refused](../screenshots/A08-evidence-swap-caught.png)
![SIGNATURE FAILED in the browser](../screenshots/app-contribution-tampered.png)

**What broke: F3 and F4.**
- **F3.** Tasks and memberships are not signed. Changing a task's points and deadline, or making a member
  a leader, by editing the database raises no warning, and the "leader" really gets leader powers.
- **F4.** Deleting a whole version row (to hide an edit) leaves the older versions looking valid.
  Nothing compares the audit log ("version 2 was saved") with the data.

**Known limit (L1).** Someone who holds the HMAC key *and* can write to the database can rewrite a record
and sign it again, and the app shows "signature valid". Without the key the attack is impossible
(table above), so the key must stay out of the database and out of backups. This is the limit stated in
Task 6 of the design report.

---

## 5. A09 Security Logging and Alerting Failures

**Attack.** Someone with write access to the database file tries to erase or rewrite the audit trail of
their own actions: `UPDATE` and `DELETE` on the log, then dropping the protection and editing a row,
deleting a middle row, deleting the newest rows, recomputing every hash after an edit, and appending a
forged entry that blames alice. Script: `attacks/05_log_tampering.py`.

**Before (no defence).** An ordinary log table can be edited or emptied and nobody can tell.

**After (our app).**

| Attacker's move | Result |
|---|---|
| `UPDATE` or `DELETE` on `activity_log` (5 variants, including wiping the table) | the database refuses: `activity_log is append-only` (SQLite triggers) |
| Drop the triggers, then edit one entry | `flask verify-chain` names the exact entry and exits with code 1 |
| Delete a middle entry | detected: the next entry no longer links to its predecessor |
| Do events get recorded? | yes: logins, failed logins, denied requests, uploads, tamper detections |
| Do passwords or private notes reach the log? | no (checked) |

![Log attacks](../screenshots/A09-verify-chain-catches.png)

**What broke: F5 and F6.**
- **F5.** The hash chain uses plain SHA-256 with no secret key. Someone with only the database file can
  delete the newest entries, rewrite an entry and recompute every hash after it, or append a forged
  entry, and `verify-chain` still says **OK**. Only a copy of the head hash saved outside the server
  would show the change.
- **F6.** Nothing runs the check automatically and nobody is alerted. The 2025 name of this category
  stresses *alerting* for this reason. `verify-chain` only runs when a person types it.

---

## 6. Findings and GitHub issues

All 13 attacks that worked trace back to six bugs, plus one gap that is not a security bug.
Each has an issue assigned to the owner of that part.

| ID | OWASP item | Bug | Script lines | Owner | Severity | Suggested fix | Issue |
|---|---|---|---|---|---|---|---|
| F1 | A09 (and A01) | Id guessing that ends in 404 is not logged (only the edit route logs it) | A01-47 | Hasib (`contributions/routes.py`) | Low | Log `access_denied_missing` wherever a scoped lookup returns nothing | #7 |
| F2 | A10 (found in the A05 run) | An id of 2^63 or more crashes any route with a 500 | A05-SQL-26 to 30 | Zainab (`security/guard.py`) | Low | Limit integer ids in the URL (a custom `int` converter with a maximum) | #8 |
| F3 | A08 | Tasks and memberships are unsigned: hand edits to points, deadline or role go unnoticed | A08-17, A08-18 | Huzaifa (`groups/`) | Medium | Sign task and membership rows like contribution versions and check them in the guard | #9 |
| F4 | A08 | A deleted version or contribution row is not noticed | A08-19 | Hasib (`contributions/`) | Medium | Link each version's signature to the previous one and add a command that checks the log against the data | #10 |
| F5 | A09 | The audit hash chain has no secret key, so a database-only attacker can rewrite or forge it undetected | A09-11 to 13 | Zainab (`security/crypto.py`, `audit.py`) | **High** | Make `next_hash` an HMAC with a key kept outside the database; also store the head hash off the server | #11 |
| F6 | A09 | No scheduled verification and no alert | A09-15 | Zainab (`cli.py`) | Medium | Run `flask verify-chain` on a timer and alert on a non-zero exit code | #12 |
| F7 | (not security) | No link from the dashboard or group page to the contribution form or history, users must type the URL | found while preparing screenshots | Huzaifa (`templates/`) | Info | Add "Log work" and "View" links | #13 |

### Where the design report and reality differ

The attacks showed three places where our written design says more than the code does today. Either
the code is fixed or the wording is corrected before the final report:

1. Task 4 lists a "periodic chain verification job that flags tampering". There is none (F6).
2. Task 6 says rebuilding the hash chain needs the server admin's keys. Today it does not (F5).
3. Task 3 says the activity log makes tampering evident. That is true for edits and deletions inside
   the chain, but not for removing the newest entries, which only the saved head hash reveals.

### After the fixes

All seven issues are closed. Rerunning `python attacks/run_all.py` on the final code
(20 December 2026) gives **151 held, 0 worked, 2 known limits**:

| Script | Defence held | Attack worked | Known limit |
|---|---:|---:|---:|
| `01_idor.py` | 48 | 0 | 0 |
| `02_sql_injection.py` | 33 | 0 | 0 |
| `03_xss.py` | 35 | 0 | 0 |
| `04_evidence_swap.py` | 19 | 0 | 1 |
| `05_log_tampering.py` | 16 | 0 | 1 |

`01_idor.py` has one more check than before because the task-status route added a ninth POST
route to the CSRF test. The second limit (A09-14) appeared with the keyed chain: someone who
also steals `HMAC_KEY` can rebuild it, which the anchor kept elsewhere still exposes.
In `04_evidence_swap.py` the task edited in A08-17 is now put back afterwards; before, it stayed
tampered and made A08-19 pass for the wrong reason.

Output of the final run, 20 December 2026:

```text
script                OWASP item                                     held  broke  limit  secs
---------------------------------------------------------------------------------------------
01_idor.py            A01  Broken Access Control                       48      0      0     5
02_sql_injection.py   A05  Injection (SQL)                             33      0      0     8
03_xss.py             A05  Injection (XSS, templates, files)           35      0      0     5
04_evidence_swap.py   A08  Software or Data Integrity Failures         19      0      1     4
05_log_tampering.py   A09  Security Logging and Alerting Failures      16      0      1    20
---------------------------------------------------------------------------------------------
TOTAL                                                                 151      0      2
```

---

## 7. Limits of this testing and how to rerun

- Everything ran against a local copy of the app. HTTPS, the reverse proxy (Nginx) and encrypted disks and
  backups are deployment settings and were not tested here.
- The rate limit keeps its counters in memory, so it resets when the server restarts (it is covered by
  unit tests, not by these scripts).
- We wrote the attacks ourselves, so they show that the defences we thought of work. They are not a
  full penetration test. Tools such as OWASP ZAP or sqlmap could be tried on a running copy as a further step.
- The scripts attack a throwaway copy only. Do not point them at systems you do not own.

To rerun everything (about 35 seconds):

```bash
source venv/bin/activate
python attacks/run_all.py
```

Or one at a time: `python attacks/01_idor.py`, `02_sql_injection.py`, `03_xss.py`,
`04_evidence_swap.py`, `05_log_tampering.py`. See `attacks/README.md`.
