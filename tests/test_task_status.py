"""Moving a task to done, so its points count in the report."""
import pytest

from app import db
from app.models import ActivityLog, Task
from tests.test_contributions import app, login  # noqa: F401  (fixture)


@pytest.fixture
def task_for_alice(app):
    with app.app_context():
        task = db.session.get(Task, 1)
        task.assigned_to = app.ids["alice"]
        task.points = 5
        db.session.commit()


def client_for(app, name):
    client = app.test_client()
    login(app, client, name)
    return client


def set_status(client, status, task_id=1):
    return client.post(f"/groups/1/tasks/{task_id}/status", data={"status": status})


def status_of(app):
    with app.app_context():
        return db.session.get(Task, 1).status


def test_assignee_starts_the_task(app, task_for_alice):
    alice = client_for(app, "alice")
    assert set_status(alice, "in_progress").status_code == 302
    assert status_of(app) == "in_progress"
    with app.app_context():
        assert db.session.query(ActivityLog).filter_by(action="task_status_changed").count() == 1


def test_only_the_leader_marks_it_done(app, task_for_alice):
    assert set_status(client_for(app, "alice"), "done").status_code == 403
    assert status_of(app) == "open"
    assert set_status(client_for(app, "leader"), "done").status_code == 302
    assert status_of(app) == "done"
    # and the member cannot undo the leader's check either
    assert set_status(client_for(app, "alice"), "open").status_code == 403


def test_done_task_counts_in_report(app, task_for_alice):
    set_status(client_for(app, "leader"), "done")
    page = client_for(app, "alice").get("/groups/1/reports/").get_data(as_text=True)
    assert "Completed task points: 5" in page
    assert "INTEGRITY WARNING" not in page  # the task was signed again


def test_leader_can_change_any_task(app, task_for_alice):
    assert set_status(client_for(app, "leader"), "in_progress").status_code == 302
    assert status_of(app) == "in_progress"


@pytest.mark.parametrize("name", ["bob", "instructor"])
def test_others_cannot_change_it(app, task_for_alice, name):
    assert set_status(client_for(app, name), "done").status_code == 403
    assert status_of(app) == "open"


def test_unknown_status_is_refused(app, task_for_alice):
    assert set_status(client_for(app, "alice"), "approved").status_code == 400
    assert status_of(app) == "open"


def test_task_of_another_group_looks_missing(app, task_for_alice):
    assert set_status(client_for(app, "leader"), "done", task_id=2).status_code == 404
