# Demo script (about 8 minutes)

What we show: three people log work, the app keeps an honest record of it, and every way of
cheating that record is either blocked or caught. Run it on one laptop, over HTTPS.

## Before the demo (5 minutes, once)

```bash
source .venv/bin/activate
flask init-db --demo --yes       # note the three passwords it prints
flask make-cert                  # self-signed certificate in instance/
flask run --cert instance/cert.pem --key instance/key.pem
```

Open `https://127.0.0.1:5000`, accept the certificate warning once, and keep a second
terminal open in the project folder with `sqlite3 instance/tracker.db` ready.
Use two browser windows (one normal, one private) so two people can be logged in at once.

| Window | User | Role |
|---|---|---|
| Normal | `demo_leader` | leader |
| Private | `demo_member` | member |
| (later) | `demo_instructor` | instructor, read only |

## 1. Logging work (1.5 min)

1. **Member**: dashboard shows the task "Write the project proposal". Click **Log Work**.
   Summary "First draft of the proposal", private note "Took 3 hours", attach a small PDF. Save.
2. Point out: the note is **encrypted** (AES-256-GCM) and only its author sees it; the file is
   stored encrypted under a random name, with its SHA-256 recorded.
3. **Member**: click **Edit**, change the summary, save. Version 2 appears, version 1 is kept.
   Both show "signature valid" and who saved them, when.
4. **Member**: on the group page set the task to **In progress**. The member cannot pick **Done**:
   only the leader verifies a task. **Leader**: set it to **Done**, then open
   **View Contribution Report**: the member now has 3 completed points.

## 2. Access control (1.5 min)

1. **Member**: open `/groups/1/tasks/assign` by typing the URL. **403**: only leaders assign.
2. **Leader**: open the member's contribution. The summary is visible, the private note is not.
   There is no Edit button, and `/groups/1/contributions/1/edit` gives **403**.
3. Change the id in the URL to `/groups/1/contributions/999`: **404**. Both attempts are now in
   the activity log (`access_denied_owner`, `access_denied_missing`).
4. Log in as **demo_instructor**: can read everything, cannot log work (403).
5. Wrong password several times in a row: the account locks for a minute, and the login form is rate
   limited (429).

## 3. Tampering with the database (3 min)

This is the main point: someone with access to the database file tries to rewrite history.

```sql
-- 1. Rewrite what the member did
UPDATE contribution_versions SET summary = 'The leader wrote all of it' WHERE id = 1;
```
Reload the contribution: version 1 has a red **SIGNATURE FAILED** card. Trying to edit it is
refused and logged as `tamper_detected`.

```sql
-- 2. Hide an edit by deleting the newest version
DELETE FROM contribution_versions WHERE id = 2;
```
Reload: version 2 shows **MISSING, deleted outside the app**. The activity log still says it
was saved, and the log cannot be changed.

```sql
-- 3. Give yourself more points, or a better role
UPDATE tasks SET points = 50 WHERE id = 1;
UPDATE memberships SET role = 'leader' WHERE id = 3;
```
The group page flags the task; the member with the forged role is refused everywhere (403).

```sql
-- 4. Cover your tracks in the activity log
UPDATE activity_log SET action = 'nothing' WHERE id = 1;
```
SQLite refuses: `activity_log is append-only`. Then in the terminal:

```bash
flask verify-chain      # OK: the chain is intact
flask verify-data       # lists every changed and missing record above
```

## 4. Attacks (1 min)

```bash
python attacks/run_all.py
```
About 35 seconds. The table shows every defence holding (0 broke) and the two known limits,
which are explained in the report: someone who steals `HMAC_KEY` itself can re-sign data.

## 5. HTTPS (30 s)

Show the padlock and the certificate (self-signed for `localhost`). In the browser's developer
tools, the response headers include `Strict-Transport-Security`, `Content-Security-Policy` and
`X-Frame-Options: DENY`, and the session cookie is `Secure; HttpOnly; SameSite=Lax`.

## If something goes wrong

- **Forgot the passwords**: run `flask init-db --demo --yes` again (it wipes the data).
- **Locked out**: wait one minute, or restart `flask run` (clears the rate limit).
- **Browser refuses the certificate**: type `thisisunsafe` on Chrome's warning page, or use
  `http://` with `COOKIE_SECURE=0 flask run` as a last resort.
