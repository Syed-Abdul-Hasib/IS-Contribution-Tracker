# Secure Group Project Contribution Tracker

CS-353 Information Security semester project, NUST SEECS, Fall 2026.
Instructor: Ms. Hirra Anwar

## About

In most group projects nobody really knows who did what. This app lets each member log their tasks and contributions, and it stores that history so a member can't edit or delete someone else's records without it being detected.

We're also going to attack our own system, then patch whatever we break.

## Planned security features

- Passwords stored as salted hashes, never in plain text
- Role-based access (group leader vs. member)
- Tamper-evident activity log, so edits to past contributions get flagged
- Encryption for sensitive data stored in the database
- Input validation against injection attacks

This list will probably change as we build.

## Tech stack

- Python 3.10 or newer
- Flask, with Flask-Login for sessions
- SQLite through Flask-SQLAlchemy
- bcrypt for password hashes

## Folder structure

```
app/
  __init__.py      app factory: create_app()
  config.py        settings, secrets read from .env
  models.py        database tables
  cli.py           flask init-db
  auth/            register, login, logout
docs/              proposal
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

## Team

- Syed Abdul Hasib
- Huzaifa Sajid
- Zainab Waqas

## Status

Work in progress
