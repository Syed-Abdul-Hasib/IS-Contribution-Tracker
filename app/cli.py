"""Command-line tools: flask init-db."""
import secrets
from datetime import timedelta

import click

from . import db
from .security.audit import verify_log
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
    def verify_chain_command():
        """Check the activity log. Names the first entry that was changed."""
        ok, bad_id, count, head = verify_log()
        if ok:
            click.echo(f"OK: {count} log entries, chain intact.")
            click.echo(f"Head hash (keep a copy outside the server): {head}")
            return
        click.echo(f"TAMPERING DETECTED: first broken entry is id {bad_id}.", err=True)
        raise SystemExit(1)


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
