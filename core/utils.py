"""Small shared helpers; no origin-specific assumptions."""
from __future__ import annotations

from datetime import datetime, timezone
import re
import sys


def filetime(value):
    """Convert Windows 100 ns ticks since 1601 to an ISO UTC timestamp."""
    # Windows stores time differently from a normal clock. Convert it to readable UTC.
    # Missing or broken timestamps stay empty so we do not invent a date.
    if not value:
        return None
    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).isoformat()
    try:
        return datetime.fromtimestamp(int(value) / 10000000 - 11644473600,
                                      timezone.utc).isoformat()
    except (ValueError, TypeError, OSError, OverflowError):
        return None



def normalize_path(value):
    # Make Windows paths and image paths comparable.
    # Dropping C: is only for searching; it does not tell us which drive a file came from.
    value = value.strip().replace('\\', '/')
    value = re.sub(r'^[A-Za-z]:', '', value)
    return '/' + '/'.join(p for p in value.split('/') if p)



def warn(state, message):
    # Keep useful caveats in the report without repeating the same one.
    # These messages explain gaps in the evidence, not just program failures.
    if message not in state['warnings']:
        state['warnings'].append(message)



def progress(message):
    # Show that a long scan is still doing work.
    # Use the error/output side channel so progress stays separate from report data.
    print(message, file=sys.stderr, flush=True)
