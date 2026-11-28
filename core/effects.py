"""What a result worked out once leaves on the case, kept so that every trace of a batch sees it (3.7).

Several results are worked out once and then kept for the rest of a run: the archive catalogue of a volume (with the
reader processes that read it), the hashes of mail-cache files and of PST/OST attachments (kept_value), and indexes that
leave nothing (main.KEPT_ACROSS_FILES, main.KEPT_IN_PLACE). While one is made it can leave notes on the case - the state
of an evidence source (core.status.record_status), a caveat (core.utils.warn), the record of the archive reader
processes (archive_extractions.archive.enter_reader_record) - and those notes are part of the report of the trace that
made it. (The content hashes of files and the Zone.Identifier cache are made again by every trace: main.restore_case
drops them.)

When several files are traced in one run (main --batch), every trace starts from the case as it was opened, and a kept
result is used again without being made again. Its notes must then be left again, the first time each trace uses it,
or the report of the second file would lack them (and, without the reset, would carry the notes the first file's trace
left). This module keeps the notes: a result is made inside recording(), which collects every note left meanwhile
(also the notes of kept results used inside it); kept() wraps them for keeping, and replay() leaves them again, once
per trace.

A run that traces one file is trace 0 throughout, and replay() of a result made in it does nothing: such a run leaves
exactly the notes it left before 3.7.
"""
from __future__ import annotations

from contextlib import contextmanager
from itertools import count

# The logs being recorded now (a result made while another is being made records into both).
_RECORDING = []
# The trace now running (main.run_batch begins a new one for every file) and the kept logs already left again in it.
_TRACE = {'number': 0, 'replayed': set()}
# A serial number for every kept log (never reused, unlike id()).
_SERIAL = count(1)
# How each kind of note is left again ('status', 'warn', 'reader'): filled in by the modules that leave them (core.status,
# core.utils, archive_extractions.archive), so that this module imports none of them.
HANDLERS = {}


def note(kind, holder, *args, **kwargs):
    # Record one note for every log being recorded: its kind ('status', 'warn', 'hash' ...), the object it was left on
    # (a volume, a context) and the arguments it was left with. Does nothing when no result is being made.
    for log in _RECORDING:
        log.append((kind, holder, args, kwargs))


@contextmanager
def recording():
    # Collect the notes left while a result is made. Yields the list they are collected in; kept() wraps it for keeping.
    # Results made inside it record into its list as well as their own.
    log = []
    _RECORDING.append(log)
    try:
        yield log
    finally:
        # Taken out by identity: two logs that hold the same notes are equal lists, and list.remove() would take the first.
        for index in range(len(_RECORDING) - 1, -1, -1):
            if _RECORDING[index] is log:
                del _RECORDING[index]
                break


def kept(log):
    # The notes of a result just made, ready to be kept with it: marked as left in the running trace, so that replay()
    # leaves them again only in later traces.
    item = {'key': next(_SERIAL), 'notes': list(log)}
    _TRACE['replayed'].add(item['key'])
    return item


def replay(item):
    # Leave the notes of a kept result again, the first time the running trace uses it (nothing in the trace that made
    # it, or when they were left already in this trace). Leaving a note again records it into the logs being recorded,
    # so a result made from kept results carries their notes.
    if not item or item['key'] in _TRACE['replayed']:
        return
    _TRACE['replayed'].add(item['key'])
    for kind, holder, args, kwargs in item['notes']:
        HANDLERS[kind](holder, *args, **kwargs)


def kept_value(store, notes, key, make):
    # The value kept under 'key' in 'store', made by make() the first time. The notes left while it was made are kept in
    # 'notes' under the same key and left again the first time a later trace of a batch uses the value (in the trace
    # that made it they were left already).
    if key in store:
        replay(notes.get(key))
        return store[key]
    with recording() as log:
        value = make()
    store[key] = value
    notes[key] = kept(log)
    return value


def first_use(item):
    # Whether the running trace uses a kept result for the first time (then its notes are left again by replay()).
    # A result whose notes were never kept counts as used already.
    return bool(item) and item['key'] not in _TRACE['replayed']


def current_trace():
    # The number of the trace now running (0 in a run that traces one file). A result that is worked out again in
    # every trace (an archive member's hash) keeps the number of the trace it belongs to.
    return _TRACE['number']


def new_trace():
    # Begin the next trace of a batch: every kept result leaves its notes again the first time it is used.
    # Returns the new trace's number.
    _TRACE['number'] += 1
    _TRACE['replayed'] = set()
    return _TRACE['number']
