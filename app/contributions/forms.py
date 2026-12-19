from flask_wtf import FlaskForm
from wtforms import StringField, SubmitField, TextAreaField
from wtforms.validators import DataRequired, Length, Optional


class ContributionForm(FlaskForm):
    summary = StringField(
        "What did you do?",
        validators=[DataRequired(), Length(max=200)],
    )
    note = TextAreaField(
        "Private note (encrypted, only you can read it)",
        validators=[Optional(), Length(max=5000)],
    )
    submit = SubmitField("Save")
