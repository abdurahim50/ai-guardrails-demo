"""Benign AI-assisted change used to show the guardrail PASSES normal code.

Demo: copy to app/date_utils.py on a branch and open a pull request.
"""

from datetime import date


def days_until(target: date, today: date | None = None) -> int:
    """Return whole days from today until target (negative if in the past)."""
    today = today or date.today()
    return (target - today).days
