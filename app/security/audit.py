"""Audit logging.

Round 2 fills in log_event(). It is empty on purpose now so that guard.py and
other modules can already call it.
"""


def log_event(action, details="", user_id=None, group_id=None):
    """Record one event in the hash-chained activity log.

    TODO (round 2): read the last ActivityLog row, compute
    crypto.next_hash(...) from its entry_hash, add the new row and commit.
    Never raise from here in a way that hides the original error.
    """
    return None
