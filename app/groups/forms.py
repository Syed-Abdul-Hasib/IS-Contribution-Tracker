from flask_wtf import FlaskForm
from wtforms import (
    StringField,
    TextAreaField,
    IntegerField,
    DateTimeLocalField,
    SelectField,
    SubmitField,
)
from wtforms.validators import (
    DataRequired,
    Length,
    NumberRange,
    Optional,
)


class CreateGroupForm(FlaskForm):
    name = StringField(
        "Group name",
        validators=[DataRequired(), Length(max=100)],
    )
    submit = SubmitField("Create Group")


class JoinGroupForm(FlaskForm):
    invite_code = StringField(
        "Invite code",
        validators=[DataRequired(), Length(max=16)],
    )
    submit = SubmitField("Join Group")


class AssignTaskForm(FlaskForm):
    title = StringField(
        "Task title",
        validators=[DataRequired(), Length(max=120)],
    )
    description = TextAreaField(
        "Description",
        validators=[Optional(), Length(max=5000)],
    )
    points = IntegerField(
        "Difficulty points",
        validators=[DataRequired(), NumberRange(min=1, max=1000)],
    )
    deadline = DateTimeLocalField(
        "Deadline",
        format="%Y-%m-%dT%H:%M",
        validators=[Optional()],
    )
    assigned_to = SelectField(
        "Assign to member",
        coerce=int,
        validators=[DataRequired()],
    )
    submit = SubmitField("Assign Task")

class TaskStatusForm(FlaskForm):
    status = SelectField(
        "Status",
        choices=["open", "in_progress", "done"],
        validators=[DataRequired()],
    )
    submit = SubmitField("Update")
