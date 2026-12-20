"""Command-line tools: flask init-db, verify-chain, verify-data, make-cert."""
import os
import secrets
from datetime import timedelta

import click

from . import db
from .security.audit import check_anchor, save_anchor, verify_log
from .security.certs import make_self_signed
from .security.integrity import check_all
from .models import Group, Membership, Task, User, utcnow


def register(app):
    @app.cli.command("init-db")
    @click.option("--demo", is_flag=True, help="Add demo users, a group and two tasks.")
    @click.option("--yes", is_flag=True, help="Do not ask before deleting existing data.")
    def init_db(demo, yes):
        """Delete all tables and create them again."""
        if not yes:
            click.confirm("This deletes every table in the database. Continue?", abort=True)
        db.drop_all()
        db.create_all()
        click.echo("Database created.")
        if demo:
            _add_demo_data()

    @app.cli.command("verify-chain")
    @click.option("--anchor", type=click.Path(dir_okay=False), envvar="AUDIT_ANCHOR",
                  help="File that remembers the log's head between runs. Keep it outside "
                       "the database, ideally on another machine. Also read from AUDIT_ANCHOR.")
    def verify_chain_command(anchor):
        """Check the activity log. Names the first entry that was changed.

        Exit code 0: all good. Exit code 1: tampering found (let your scheduler alert on it).
        """
        ok, bad_id, count, head = verify_log()
        if not ok:
            click.echo(f"TAMPERING DETECTED: first broken entry is id {bad_id}.", err=True)
            raise SystemExit(1)
        if anchor:
            anchor_ok, message = check_anchor(anchor)
            if not anchor_ok:
                click.echo(f"TAMPERING DETECTED: {message}.", err=True)
                raise SystemExit(1)
            save_anchor(anchor, count, head)
        click.echo(f"OK: {count} log entries, chain intact.")
        if anchor:
            click.echo(f"Anchor updated: {anchor}")
        else:
            click.echo(f"Head hash (keep a copy outside the server): {head}")
            click.echo("Tip: use --anchor FILE so cut-off entries are detected too.")

    @app.cli.command("verify-data")
    def verify_data_command():
        """Check every signed record and compare the data with the audit log.

        Finds rows changed by hand, and rows deleted to hide an edit.
        Run it together with verify-chain. Exit code 1 means a problem was found.
        """
        problems = check_all()
        if problems:
            for problem in problems:
                click.echo(f"TAMPERING DETECTED: {problem}", err=True)
            raise SystemExit(1)
        click.echo("OK: every task, membership and contribution version checks out, "
                   "and nothing the log mentions is missing.")

    @app.cli.command("make-cert")
    def make_cert_command():
        """Make a self-signed certificate so the demo runs over HTTPS."""
        cert = os.path.join(app.instance_path, "cert.pem")
        key = os.path.join(app.instance_path, "key.pem")
        fingerprint = make_self_signed(cert, key)
        click.echo(f"Wrote {cert} and {key} (the key is readable by you only).")
        click.echo(f"SHA-256 fingerprint: {fingerprint}")
        click.echo("Start the app with:")
        click.echo("  flask run --cert instance/cert.pem --key instance/key.pem")
        click.echo("then open https://127.0.0.1:5000 and accept the browser warning once.")


def _add_demo_data():
    # Random passwords each run, so there are no known default logins (OWASP A05).
    people = [("demo_instructor", "instructor"), ("demo_leader", "leader"), ("demo_member", "member")]
    users = {}
    passwords = {}
    for username, _ in people:
        passwords[username] = secrets.token_urlsafe(9)
        user = User(username=username)
        user.set_password(passwords[username])
        db.session.add(user)
        users[username] = user
    db.session.flush()

    leader = users["demo_leader"]
    group = Group(name="Demo group", invite_code=secrets.token_urlsafe(9), created_by=leader.id)
    db.session.add(group)
    db.session.flush()
    for username, role in people:
        db.session.add(Membership(user_id=users[username].id, group_id=group.id, role=role))

    now = utcnow()
    db.session.add_all([
        Task(group_id=group.id, title="Write the project proposal", points=3,
             deadline=now + timedelta(days=7), assigned_to=users["demo_member"].id,
             created_by=leader.id),
        Task(group_id=group.id, title="Build the login page", points=5,
             deadline=now + timedelta(days=14), assigned_to=leader.id,
             created_by=leader.id),
    ])
    db.session.commit()

    click.echo("Demo data added. These passwords are shown only once:")
    for username, role in people:
        click.echo(f"  {username:<16} {role:<11} {passwords[username]}")
