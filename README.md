# Secure Group Project Contribution Tracker

CS-353 Information Security semester project, NUST SEECS, Fall 2026.
Instructor: Ms. Hirra Anwar

## About

In most group projects nobody really knows who did what. In this app a leader assigns tasks, members
log their work on each task (with an optional evidence file), and an instructor can read everything.
Every save is kept as a new version, signed, and written to an activity log that can only grow, so
nobody can change or delete a record, even directly in the database, without it showing in red.

We also attacked our own app (OWASP Top 10:2025 items A01, A05, A08 and A09), filed every bug we
found as an issue, and fixed it. Final run: 151 attacks stopped, 0 worked.

## Security features

- **Passwords:** bcrypt, same answer and same timing for unknown users, lockout with back-off,
  login rate limit
- **Sessions:** `Secure`, `HttpOnly`, `SameSite=Lax` cookies, 30-minute idle timeout
- **Access control:** instructor, leader and member roles per group; every query scoped by group,
  so changing an id in the URL finds nothing; every refusal logged
- **Confidentiality:** private notes and evidence files encrypted with AES-256-GCM, bound to their record
- **Integrity:** HMAC-SHA256 signatures on contribution versions, tasks and memberships; SHA-256 of
  every file; versions never overwritten; deleted rows found by comparing the data with the log
- **Activity log:** keyed hash chain, `UPDATE` and `DELETE` blocked by triggers, anchor file
- **Web:** CSRF tokens, Content-Security-Policy and other security headers, upload checks,
  HTTPS with HSTS for the demo

## Tech stack

- Python 3.10 or newer
- Flask, Flask-Login, Flask-WTF, Flask-Limiter
- SQLite through Flask-SQLAlchemy
- bcrypt, cryptography

## Folder structure

```
app/
  __init__.py      app factory: create_app()
  config.py        settings, secrets read from .env
  models.py        database tables
  cli.py           flask init-db, verify-chain, verify-data, make-cert
  auth/            register, login, logout
  groups/          groups, invite codes, tasks, task status
  contributions/   log work, versions, evidence files
  reports/         per-member report
  security/        crypto, access guards, audit log, signing, headers, integrity checks
attacks/           five attack scripts (see attacks/README.md)
docs/              report, slides, demo script, screenshots
tests/             pytest tests
.env.example       copy to .env and fill in
requirements.txt   pinned packages
```

## Setup

```bash
git clone https://github.com/Syed-Abdul-Hasib/IS-Contribution-Tracker.git
cd IS-Contribution-Tracker
python3 -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
cp .env.example .env             # Windows: copy .env.example .env
```

Open `.env` and fill in `SECRET_KEY`, `AES_KEY` and `HMAC_KEY`. Make each one with the command below, and use a different value for each:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

Then create the database and start the app:

```bash
flask init-db --demo             # deletes and recreates the database
flask run
```

`--demo` adds three demo users (instructor, leader, member), one group and two tasks. Their passwords are random and printed once in the terminal. Open http://127.0.0.1:5000 and log in with one of them.

Never commit `.env`, the database or the `uploads/` folder. `.gitignore` already leaves them out.

### Over HTTPS

```bash
flask make-cert                  # self-signed certificate in instance/
flask run --cert instance/cert.pem --key instance/key.pem
```

Open https://127.0.0.1:5000 and accept the browser's warning once (the certificate is self-signed).
Over HTTPS the app also sends HSTS. For plain `http://` on another machine than localhost, start it
with `COOKIE_SECURE=0`, otherwise the browser will not send the session cookie.

## Checking the data

```bash
flask verify-chain               # the activity log has not been changed
flask verify-data                # every signed record checks out, nothing was deleted
```

Both exit with code 1 on a problem, so they can run from cron. See `docs/audit-log-check.md`.

## Tests and attacks

```bash
pytest                           # 157 tests, about 8 seconds
python attacks/run_all.py        # five attack scripts, about 50 seconds
```

The attack scripts only touch a throwaway copy of the app, never your database.

## Documents

- [Final report](docs/report/report.pdf), and the full [attack write-up](docs/report/attacks.md)
- Slides: [PowerPoint](docs/slides/slides.pptx), [PDF](docs/slides/slides.pdf) and [speaker notes](docs/slides/presentation.md)
- [Demo script](docs/demo.md)

## Team

| Member | Turns | Main parts |
|---|---|---|
| Syed Abdul Hasib | 1, 4, 9 | skeleton, login, contributions and evidence, fixes, HTTPS, report |
| Huzaifa Sajid | 2, 5, 8 | pages, CSRF and headers, groups and tasks, reports, signed tasks and roles |
| Zainab Waqas | 3, 6, 7 | crypto, access guards, audit log, lockout and sessions, attacks |

## Status

Finished: version 1.0, December 2026.
