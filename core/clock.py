"""Changes of the system clock (Security event 4616) and what they mean for the times the tool compares.

Every time the tool compares - a program start with a file creation, a download's start with the creation
of the file it saved - was written by the clock of the computer at that moment. If the clock was changed
between two such moments, their recorded distance is not their real distance. A clock set back by an hour
makes a program that ran an hour before a file appear to have started a minute before it; a clock set
forward hides a program that really did start a minute before. Windows records every change of the system
time as Security event 4616, with the time before the change (PreviousTime) and after it (NewTime).

  * A change is LISTED when it moves the clock by at least CLOCK_STEP_LISTED (2 s, the tolerance the tool
    already allows between the times of two records). Smaller ones are routine corrections by the time
    service; they are counted, not listed, and change nothing.
  * The recorded times between the old and the new reading of a change are the ones it disturbs: when the
    clock was set back they occur twice (once before the change, once after) and cannot be placed; when it
    was set forward they were skipped. A comparison of two recorded times CROSSES a change when the span
    between them meets that interval; only then is its result uncertain (with one change, exactly then).
  * The event exists only when "Audit Security State Change" was on (it is by default) and the record
    survives. A clock change without a record is not seen - the absence of 4616 is not proof that the clock
    was never changed.
"""
from __future__ import annotations

from datetime import timedelta

from core.sources import evtx_source
from core.utils import parse_time

CLOCK_STEP_LISTED = timedelta(seconds=2)
SECURITY_LOG_SOURCE = 'image:/windows/system32/winevt/logs/security.evtx'


def step_words(seconds):
    # A clock step in words ('set back by 1 h 0 min 5 s', 'set forward by 42 s'); the exact number of
    # seconds stays in the data beside it.
    whole = int(round(abs(seconds)))
    hours, rest = divmod(whole, 3600)
    minutes, secs = divmod(rest, 60)
    if hours:
        size = f'{hours} h {minutes} min' + (f' {secs} s' if secs else '')
    elif minutes:
        size = f'{minutes} min' + (f' {secs} s' if secs else '')
    else:
        size = f'{abs(seconds):.1f} s' if abs(seconds) < 10 else f'{secs} s'
    return ('set back by ' if seconds < 0 else 'set forward by ') + size



def clock_changes(events):
    # The 4616 records of a Security log as clock changes, oldest record first:
    # ({'recorded_utc', 'previous_utc', 'new_utc', 'step_seconds', 'process', 'user', 'ref'} for every
    # change of at least CLOCK_STEP_LISTED, number of smaller corrections). A record whose times cannot be
    # read is listed with step None, because a change of unknown size may be any size.
    listed, small = [], 0
    for event in sorted(events, key=lambda e: (e.get('_TimeCreated') or '', str(e.get('EventRecordID') or ''))):
        before, after = parse_time(event.get('PreviousTime')), parse_time(event.get('NewTime'))
        step = (after - before).total_seconds() if before and after else None
        if step is not None and abs(step) < CLOCK_STEP_LISTED.total_seconds():
            small += 1
            continue
        process = event.get('ProcessName') or None
        written = parse_time(event.get('_TimeCreated'))
        listed.append({'recorded_utc': written.isoformat() if written else event.get('_TimeCreated'),
                       'previous_utc': before.isoformat() if before else None,
                       'new_utc': after.isoformat() if after else None, 'step_seconds': round(step, 3) if step is not None else None,
                       'process': None if process in ('-', '') else process, 'user': event.get('SubjectUserName'),
                       'ref': evtx_source('Security', 4616, event.get('EventRecordID'), event.get('_TimeCreated'),
                                          event.get('_source') or SECURITY_LOG_SOURCE, image=process,
                                          volume=event.get('_volume_offset'), item=event.get('_evidence_item'))})
    return listed, small



def log_of(change):
    # The log a change was read from, as it is written in ids: 'vol@<byte offset>' for the Security log of a
    # volume of the image (one Windows installation each), the tag of a supplied file, or None.
    ref = change.get('ref') or {}
    if ref.get('evidence_item'):
        return str(ref['evidence_item'])
    return f"vol@{ref['volume_offset']}" if ref.get('volume_offset') is not None else None



def merge_changes(lists):
    # One list of clock changes from several Security logs. Every change keeps the log it was read from.
    # A record found again in another log is the same record only when EVERYTHING it says is equal -
    # record number, the three times, the program and the user: that happens when one log is a copy of
    # the other (an exported copy, a cloned installation). It is then listed once, and the other logs
    # that hold it are named in 'also_recorded_in'. Records that agree in number and time but not in
    # content are two changes (review of 3.2.0: the key was the number and the times, and the copy's
    # origin was dropped).
    held, merged = {}, []
    for change in sorted((c for changes in lists for c in changes or []),
                         key=lambda c: (c.get('recorded_utc') or '', c.get('previous_utc') or '', log_of(c) or '')):
        key = (str(change['ref'].get('event_record_id')), change.get('recorded_utc'), change.get('previous_utc'),
               change.get('new_utc'), (change.get('process') or '').casefold(), change.get('user'))
        first = held.get(key)
        if first is None:
            held[key] = change = dict(change, also_recorded_in=list(change.get('also_recorded_in') or []))
            merged.append(change)
            continue
        for place in [log_of(change)] + list(change.get('also_recorded_in') or []):
            if place and place != log_of(first) and place not in first['also_recorded_in']:
                first['also_recorded_in'].append(place)
    return merged



def disturbed_interval(change):
    # The recorded times a change disturbs: from the earlier to the later of its two readings. A change
    # whose times could not be read disturbs every comparison around the moment it was recorded.
    before, after = parse_time(change.get('previous_utc')), parse_time(change.get('new_utc'))
    if before is None or after is None:
        when = parse_time(change.get('recorded_utc'))
        return (when, when) if when else (None, None)
    return min(before, after), max(before, after)



def crossing(changes, start, end):
    # The changes that a comparison of the recorded times 'start' and 'end' crosses (see the module
    # text): those whose disturbed interval meets the span between the two. Times may come in either order.
    if start is None or end is None or not changes:
        return []
    low, high = min(start, end), max(start, end)
    hits = []
    for change in changes:
        first, last = disturbed_interval(change)
        if first is not None and first <= high and last >= low:
            hits.append(change)
    return hits



def change_text(change):
    # One clock change in a sentence, with the record it comes from, for the anomaly a step carries
    # (see crossing_note).
    record = change['ref'].get('event_record_id')
    who = f" by {change['process']}" if change.get('process') else ''
    if change.get('step_seconds') is None:
        what = f"changed by an amount that could not be read (record written at {change.get('recorded_utc')})"
    else:
        what = (f"{step_words(change['step_seconds'])} (from {change['previous_utc']} to {change['new_utc']})")
    where = f' of the log {log_of(change)}' if log_of(change) else ''
    return f'the system clock was {what}{who} - Security event 4616, record {record}{where}'



def crossing_note(changes, what):
    # The anomaly text for a step whose compared times ('what', e.g. 'the start of the download and the
    # creation of the file') lie across one or more clock changes.
    named = '; '.join(change_text(c) for c in changes[:3]) + (f'; and {len(changes) - 3} more' if len(changes) > 3 else '')
    return (f'The system clock was changed between times this step compares ({what}): {named}. Recorded times on the two '
            'sides of a change are not on the same clock, so their order and distance as recorded may not be the real ones.')



def change_line(change):
    # A clock change as a timeline line ('System clock set back by 1 h 0 min (from ... to ...) by ...').
    # The record it comes from is the line's source, so it is not repeated in the text.
    who = f" by {change['process']}" if change.get('process') else ''
    if change.get('step_seconds') is None:
        return f'System clock changed by an amount that could not be read{who}'
    return f"System clock {step_words(change['step_seconds'])} (from {change['previous_utc']} to {change['new_utc']}){who}"



ONE_CLOCK_NOTE = ('The changes recorded by every Security log of the case are applied to every comparison of times: a '
                  'computer has one clock, whichever installation set it. Should the image hold installations of different '
                  'computers, this can only make the tool more cautious (it then abstains where it need not).')
NO_RECORD_NOTE = ('A change of the system clock is known only from Security event 4616. Where the log does not reach back, '
                  'was cleared, or the audit setting "Security State Change" was off, a change leaves no record: the absence '
                  'of 4616 records is not proof that the clock was never changed.')


def clock_summary(audit, unreadable_states=()):
    # The case-wide view of the system clock for the report: every listed change, how many small
    # corrections were not listed, and the span of the Security log(s) the statement rests on. 'audit' is
    # the combined process-audit view (execution.evidence.combine_execution) or None when it was not built.
    if audit is None:
        return {'examined': False, 'reason': 'execution evidence was not collected (--skip-execution): the Security log was not read'}
    state = audit.get('log_state')
    if state in unreadable_states or (state is None and not audit.get('first_record_utc') and not audit.get('processes')):
        return {'examined': False, 'reason': 'no Security log could be read' + (f" ({audit.get('log_detail') or state})" if state else '')}
    changes = list(audit.get('clock_changes') or [])
    by_log = {}
    for change in changes:
        by_log[log_of(change) or 'log not named'] = by_log.get(log_of(change) or 'log not named', 0) + 1
    return {'examined': True, 'changes': changes, 'changes_by_log': dict(sorted(by_log.items())),
            'small_corrections_not_listed': audit.get('clock_corrections_not_listed') or 0,
            'listed_from_seconds': CLOCK_STEP_LISTED.total_seconds(),
            'log_first_record_utc': audit.get('first_record_utc'), 'log_last_record_utc': audit.get('last_record_utc'),
            'note': NO_RECORD_NOTE, 'note_on_several_logs': ONE_CLOCK_NOTE if len(by_log) > 1 else None}
